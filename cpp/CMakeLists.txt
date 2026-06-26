cmake_minimum_required(VERSION 3.12)
project(M340DigitalTwin VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Include directory ──────────────────────────────────────────────────────
include_directories(include)

# ── Platform socket library ───────────────────────────────────────────────
if(WIN32)
    set(SOCKET_LIBS ws2_32)
else()
    set(SOCKET_LIBS "")
endif()

# ── ASAN / sanitizer support (enable with -DASAN=ON for fuzzing) ──────────
option(ASAN "Enable AddressSanitizer" OFF)
if(ASAN)
    if(MSVC)
        add_compile_options(/fsanitize=address)
    else()
        add_compile_options(-fsanitize=address -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address)
    endif()
    message(STATUS "AddressSanitizer enabled")
endif()

# ── Shared library ────────────────────────────────────────────────────────
add_library(m340twin_lib STATIC
    src/vxworks_compat.cpp
    src/plc_runtime.cpp
    src/fc125_handler.cpp
    src/modbus_server.cpp
)
target_link_libraries(m340twin_lib ${SOCKET_LIBS})
if(NOT WIN32)
    target_link_libraries(m340twin_lib pthread)
endif()

# ── Main executable ───────────────────────────────────────────────────────
add_executable(m340_twin src/twin_main.cpp)
target_link_libraries(m340_twin m340twin_lib)

# ── Install ───────────────────────────────────────────────────────────────
install(TARGETS m340_twin DESTINATION bin)

# ── Build info ────────────────────────────────────────────────────────────
message(STATUS "M340 Digital Twin C++ build")
message(STATUS "  Language standard: C++17")
message(STATUS "  Class names match demangled M340 firmware symbols")
message(STATUS "  AddressSanitizer: ${ASAN}")
message(STATUS "  Platform socket lib: ${SOCKET_LIBS}")
