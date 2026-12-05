package com.fp.vpn

object TunNative {
    val nativeOk: Boolean = try { System.loadLibrary("fpvpn-native"); true } catch (t: Throwable) { false }

    external fun start(tunFd: Int, socksPort: Int): Int
    external fun stop(): Int
}