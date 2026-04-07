#pragma once
#include <cstdint>
#include <array>
#include <utility>

namespace quantum_sim_ps1 {

using u8 = std::uint8_t;

enum class spin_c : u8 {};
enum class spin_u : u8 {};
enum class spin_p : u8 {};

struct spin2x2 final {
    static constexpr u8 sites = 4;
    static constexpr u8 pairs = 2;
    static constexpr u8 states = 16;

private:
    static constexpr u8 M = 0xF;

    static constexpr std::array<std::array<u8,4>,16> P2C {{
        {{0,0,0,0}},{{1,0,0,0}},{{0,1,0,0}},{{1,1,0,0}},
        {{0,0,1,0}},{{1,0,1,0}},{{0,1,1,0}},{{1,1,1,0}},
        {{0,0,0,1}},{{1,0,0,1}},{{0,1,0,1}},{{1,1,0,1}},
        {{0,0,1,1}},{{1,0,1,1}},{{0,1,1,1}},{{1,1,1,1}}
    }};

    static constexpr std::array<std::array<u8,2>,16> P2U {{
        {{0,0}},{{1,0}},{{2,0}},{{3,0}},
        {{0,1}},{{1,1}},{{2,1}},{{3,1}},
        {{0,2}},{{1,2}},{{2,2}},{{3,2}},
        {{0,3}},{{1,3}},{{2,3}},{{3,3}}
    }};

    static constexpr std::array<bool,16> D {{
        true,false,false,false,
        false,true,false,false,
        false,false,true,false,
        false,false,false,true
    }};

    static constexpr u8 r(spin_p p) noexcept {
        return static_cast<u8>(p) & M;
    }

public:
    static constexpr bool valid(spin_p p) noexcept {
        return (static_cast<u8>(p) & ~M) == 0;
    }

    static constexpr spin_c site(spin_p p, u8 i) noexcept {
        return spin_c{ P2C[r(p)][i & 3] };
    }

    static constexpr spin_u pair(spin_p p, u8 d) noexcept {
        return spin_u{ P2U[r(p)][d & 1] };
    }

    static constexpr spin_u make_pair(spin_c a, spin_c b) noexcept {
        return spin_u{
            (static_cast<u8>(a) & 1) |
            ((static_cast<u8>(b) & 1) << 1)
        };
    }

    static constexpr spin_p make_p(spin_c a, spin_c b,
                                   spin_c c, spin_c d) noexcept {
        return spin_p{
            (static_cast<u8>(a) & 1) |
            ((static_cast<u8>(b) & 1) << 1) |
            ((static_cast<u8>(c) & 1) << 2) |
            ((static_cast<u8>(d) & 1) << 3)
        };
    }

    static constexpr spin_p pair_to_p(spin_u p0, spin_u p1) noexcept {
        return spin_p{
            (static_cast<u8>(p0) & 3) |
            ((static_cast<u8>(p1) & 3) << 2)
        };
    }

    static constexpr spin_p flip(spin_p p, u8 b) noexcept {
        return spin_p{ r(p) ^ (1 << (b & 3)) };
    }

    static constexpr spin_p mask(u8 b) noexcept {
        return spin_p{ 1 << (b & 3) };
    }

    static constexpr bool diagonal(spin_p p) noexcept {
        return D[r(p)];
    }

    static constexpr u8 popcount(spin_p p) noexcept {
        u8 v = r(p);
        v = v - ((v >> 1) & 0x55);
        v = (v & 0x33) + ((v >> 2) & 0x33);
        return (v + (v >> 4)) & 0x0F;
    }

    static constexpr spin_p normalize(spin_p p) noexcept {
        return spin_p{ r(p) };
    }

    static constexpr std::array<spin_p,4> candidates(spin_p p) noexcept {
        return {
            spin_p{ r(p) ^ 1 },
            spin_p{ r(p) ^ 2 },
            spin_p{ r(p) ^ 4 },
            spin_p{ r(p) ^ 8 }
        };
    }

    static constexpr std::array<std::array<spin_p,4>,16> transition_table() noexcept {
        std::array<std::array<spin_p,4>,16> t{};
        for (u8 p = 0; p < 16; ++p)
            for (u8 i = 0; i < 4; ++i)
                t[p][i] = spin_p{ p ^ (1 << i) };
        return t;
    }

    template<typename F>
    static constexpr void for_each(F&& f) noexcept {
        for (u8 p = 0; p < 16; ++p)
            f(spin_p{p});
    }
};

static_assert(sizeof(spin_p) == 1);
static_assert(sizeof(spin_c) == 1);
static_assert(sizeof(spin_u) == 1);

}