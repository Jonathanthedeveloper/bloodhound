cmake_minimum_required(VERSION 3.16)
project(bloodhound LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(BLOODHOUND_METAL "Enable Apple Metal GPU backend" ON)
option(BLOODHOUND_OPENCL "Enable OpenCL cross-vendor GPU backend (auto-detected)" ON)
option(BLOODHOUND_VULKAN "Enable Vulkan compute GPU backend (auto-detected)" ON)
option(BLOODHOUND_CUDA "Enable NVIDIA CUDA GPU backend (auto-detected)" ON)
option(BLOODHOUND_PORTABLE "Build portable CPU-only binary (disables all GPU backends)" OFF)

if(BLOODHOUND_PORTABLE)
  set(BLOODHOUND_METAL OFF)
  set(BLOODHOUND_OPENCL OFF)
  set(BLOODHOUND_VULKAN OFF)
  set(BLOODHOUND_CUDA OFF)
endif()

set(BLOODHOUND_SRC
  src/bloodhound.mm
  src/bip32.cpp
  src/checkpoint.cpp
  src/cpu_backend.cpp
  src/opencl_backend.cpp
  src/vulkan_backend.cpp
  src/backend.cpp
  src/secp_gpu.cpp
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

# Optional cross-vendor OpenCL GPU backend
if(BLOODHOUND_OPENCL)
  find_package(OpenCL QUIET)
  if(OpenCL_FOUND)
    message(STATUS "OpenCL backend: ENABLED (${OpenCL_LIBRARIES})")
    target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_OPENCL=1)
    target_include_directories(bloodhound PRIVATE ${OpenCL_INCLUDE_DIRS})
    target_link_libraries(bloodhound PRIVATE ${OpenCL_LIBRARIES})
  else()
    message(STATUS "OpenCL backend: DISABLED (OpenCL SDK/headers not found)")
    target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_OPENCL=0)
  endif()
else()
  target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_OPENCL=0)
endif()

# Optional cross-vendor Vulkan compute GPU backend
if(BLOODHOUND_VULKAN)
  find_package(Vulkan QUIET)
  if(Vulkan_FOUND)
    message(STATUS "Vulkan backend: ENABLED (${Vulkan_LIBRARIES})")
    target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_VULKAN=1)
    target_include_directories(bloodhound PRIVATE ${Vulkan_INCLUDE_DIRS})
    target_link_libraries(bloodhound PRIVATE Vulkan::Vulkan)
    find_program(GLSLC_EXECUTABLE NAMES glslc glslangValidator)
    if(GLSLC_EXECUTABLE)
      set(SPV_OUT ${CMAKE_CURRENT_BINARY_DIR}/sha256_scan.spv)
      set(SECP_SPV_OUT ${CMAKE_CURRENT_BINARY_DIR}/secp256k1.spv)
      if(GLSLC_EXECUTABLE MATCHES "glslangValidator")
        add_custom_command(OUTPUT ${SPV_OUT}
          COMMAND ${GLSLC_EXECUTABLE} -V ${CMAKE_CURRENT_SOURCE_DIR}/src/sha256_scan.comp -o ${SPV_OUT}
          DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/sha256_scan.comp
          COMMENT "Compiling Vulkan compute shader sha256_scan.comp -> sha256_scan.spv")
        add_custom_command(OUTPUT ${SECP_SPV_OUT}
          COMMAND ${GLSLC_EXECUTABLE} -V ${CMAKE_CURRENT_SOURCE_DIR}/src/secp256k1.comp -o ${SECP_SPV_OUT}
          DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/secp256k1.comp
          COMMENT "Compiling Vulkan compute shader secp256k1.comp -> secp256k1.spv")
      else()
        add_custom_command(OUTPUT ${SPV_OUT}
          COMMAND ${GLSLC_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/src/sha256_scan.comp -o ${SPV_OUT}
          DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/sha256_scan.comp
          COMMENT "Compiling Vulkan compute shader sha256_scan.comp -> sha256_scan.spv")
        add_custom_command(OUTPUT ${SECP_SPV_OUT}
          COMMAND ${GLSLC_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/src/secp256k1.comp -o ${SECP_SPV_OUT}
          DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/secp256k1.comp
          COMMENT "Compiling Vulkan compute shader secp256k1.comp -> secp256k1.spv")
      endif()
      add_custom_target(vulkan_shaders ALL DEPENDS ${SPV_OUT} ${SECP_SPV_OUT})
      add_dependencies(bloodhound vulkan_shaders)
    endif()
  else()
    message(STATUS "Vulkan backend: DISABLED (Vulkan SDK not found)")
    target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_VULKAN=0)
  endif()
else()
  target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_VULKAN=0)
endif()

# Optional NVIDIA CUDA GPU backend
if(BLOODHOUND_CUDA)
  include(CheckLanguage)
  check_language(CUDA)
  if(CMAKE_CUDA_COMPILER)
    enable_language(CUDA)
    message(STATUS "CUDA backend: ENABLED (${CMAKE_CUDA_COMPILER})")
    target_sources(bloodhound PRIVATE src/cuda_backend.cu)
    set_source_files_properties(src/cuda_backend.cu PROPERTIES LANGUAGE CUDA)
    target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_CUDA=1)
    set_target_properties(bloodhound PROPERTIES CUDA_STANDARD 17 CUDA_STANDARD_REQUIRED ON)
  else()
    message(STATUS "CUDA backend: DISABLED (CUDA compiler not found)")
    target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_CUDA=0)
  endif()
else()
  target_compile_definitions(bloodhound PRIVATE BLOODHOUND_USE_CUDA=0)
endif()

# Copy bundled wordlists beside the built binary so CLI tests and local runs
# find them automatically.
add_custom_command(TARGET bloodhound POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          ${CMAKE_CURRENT_SOURCE_DIR}/wordlists
          $<TARGET_FILE_DIR:bloodhound>/wordlists
  COMMENT "Copying wordlists next to bloodhound binary"
)

include(CTest)
if(BUILD_TESTING)
  add_executable(bloodhound_unit_tests
    tests/unit_test.cpp
    src/bip32.cpp
    src/checkpoint.cpp
  )
  target_include_directories(bloodhound_unit_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src ${SODIUM_INCLUDE_DIRS})
  target_compile_definitions(bloodhound_unit_tests PRIVATE
    BLOODHOUND_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
  target_link_libraries(bloodhound_unit_tests PRIVATE
    OpenSSL::Crypto ${SODIUM_LIBRARIES} Threads::Threads)
  add_test(NAME unit_tests COMMAND bloodhound_unit_tests)
  add_test(
    NAME cli_test
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_test.sh $<TARGET_FILE:bloodhound>
  )
endif()

install(TARGETS bloodhound RUNTIME DESTINATION bin)
