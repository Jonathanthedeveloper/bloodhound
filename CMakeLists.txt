cmake_minimum_required(VERSION 3.16)
project(bloodhound LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(BLOODHOUND_METAL "Enable Apple Metal GPU backend" ON)
option(BLOODHOUND_PORTABLE "Build portable CPU-only binary (disables Metal)" OFF)

if(BLOODHOUND_PORTABLE)
  set(BLOODHOUND_METAL OFF)
endif()

set(BLOODHOUND_SRC
  src/bloodhound.mm
  src/cpu_backend.cpp
  src/backend.cpp
)
if(APPLE AND BLOODHOUND_METAL)
  list(APPEND BLOODHOUND_SRC src/metal_backend.mm)
endif()

add_executable(bloodhound ${BLOODHOUND_SRC})
target_include_directories(bloodhound PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

find_package(OpenSSL REQUIRED)
find_package(PkgConfig QUIET)

# libsodium
find_package(unofficial-sodium CONFIG QUIET)
if(unofficial-sodium_FOUND)
  set(SODIUM_LIBRARIES unofficial-sodium::sodium)
  set(SODIUM_INCLUDE_DIRS "")
  set(SODIUM_FOUND TRUE)
endif()
if(NOT SODIUM_FOUND AND PkgConfig_FOUND)
  pkg_check_modules(SODIUM QUIET libsodium)
endif()
if(NOT SODIUM_FOUND)
  find_path(SODIUM_INCLUDE_DIR sodium.h)
  find_library(SODIUM_LIBRARY NAMES sodium libsodium)
  if(SODIUM_INCLUDE_DIR AND SODIUM_LIBRARY)
    set(SODIUM_FOUND TRUE)
    set(SODIUM_INCLUDE_DIRS ${SODIUM_INCLUDE_DIR})
    set(SODIUM_LIBRARIES ${SODIUM_LIBRARY})
  endif()
endif()
if(NOT SODIUM_FOUND)
  message(FATAL_ERROR "libsodium not found. Install libsodium (or pkg-config libsodium/vcpkg).")
endif()

target_include_directories(bloodhound PRIVATE ${SODIUM_INCLUDE_DIRS})
target_link_libraries(bloodhound PRIVATE OpenSSL::Crypto ${SODIUM_LIBRARIES})

if(APPLE AND BLOODHOUND_METAL)
  enable_language(OBJCXX)
  set_source_files_properties(src/bloodhound.mm PROPERTIES LANGUAGE OBJCXX)
  if(TARGET bloodhound)
    # metal_backend.mm is only present in this branch/config
  endif()
  set_source_files_properties(src/metal_backend.mm PROPERTIES LANGUAGE OBJCXX)
  target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_METAL=1)
  target_compile_options(bloodhound PRIVATE -fobjc-arc -Wno-deprecated-declarations)
  target_link_libraries(bloodhound PRIVATE "-framework Metal" "-framework Foundation")
else()
  # Compile .mm as plain C++ on non-Apple or portable builds.
  set_source_files_properties(src/bloodhound.mm PROPERTIES LANGUAGE CXX)
  target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_METAL=0)
endif()

find_package(Threads REQUIRED)
target_link_libraries(bloodhound PRIVATE Threads::Threads)

install(TARGETS bloodhound RUNTIME DESTINATION bin)
