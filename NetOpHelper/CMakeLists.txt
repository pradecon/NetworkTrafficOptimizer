cmake_minimum_required(VERSION 3.16)

project(NetOpHelper VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Core)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core)

# --- netlink (libnl) detection ---
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBNL REQUIRED IMPORTED_TARGET libnl-3.0)

add_executable(NetOpHelper
  main.cpp
  net.cpp
  net.h
  appblock.cpp
  appblock.h
)

target_link_libraries(NetOpHelper
  PRIVATE
    Qt${QT_VERSION_MAJOR}::Core
    PkgConfig::LIBNL
)

# Provide version string to the code (used by main.cpp if defined)
target_compile_definitions(NetOpHelper PRIVATE
  NETOPHELPER_VERSION="${PROJECT_VERSION}"
)

include(GNUInstallDirs)
install(TARGETS NetOpHelper
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
