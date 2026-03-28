cmake_minimum_required(VERSION 3.10)
project(bailian-toolsuite)


# 设置编译器特定设置
if(MSVC)
    # 设置字符集为 Unicode
    add_compile_definitions(UNICODE _UNICODE)
    
    # 支持中文路径和字符
    add_compile_options(/utf-8)
    
    # 设置警告级别
    add_compile_options(/W3)
    
    # 禁用特定警告
    add_compile_options(/wd4244 /wd4101 /wd4042 /wd4305 /wd4996)
    
    # 设置语言标准
    add_compile_options(/std:c++latest)
    
    # 设置子系统为Windows
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} /SUBSYSTEM:WINDOWS")
endif()

# 设置C++标准
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 设置输出目录为当前目录
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(scan_address WIN32 scan_address.cpp)
add_executable(modify_all WIN32 modify.cpp)

target_link_libraries(scan_address PRIVATE user32 psapi)
target_link_libraries(modify_all PRIVATE user32 psapi)

if(MSVC)
    set_target_properties(scan_address modify_all PROPERTIES
        LINK_FLAGS "/SUBSYSTEM:CONSOLE"
    )
endif()