/*
 * config.h for building the htscodecs sources (git submodule), which
 * #include "config.h".  Nothing is defined, so htscodecs uses its portable
 * scalar code paths; its SIMD rANS variants compile to nothing without
 * the HAVE_AVX2 / HAVE_AVX512 / HAVE_SSE4_1 style macros.
 */
