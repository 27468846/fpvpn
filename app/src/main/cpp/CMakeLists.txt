cmake_minimum_required(VERSION 3.22.1)
project("fpvpn-native" C)

add_library(fpvpn-native SHARED native-lib.c)

find_library(log-lib log)
target_link_libraries(fpvpn-native ${log-lib})