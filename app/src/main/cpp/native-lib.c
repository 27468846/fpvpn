#include <jni.h>
#include <android/log.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "fpvpn-native", __VA_ARGS__)

//  seam stub：先保证能编译，随后替换为 vendor 的 tun2socks(lwIP/badvpn) 实现。
JNIEXPORT jint JNICALL
Java_com_fp_vpn_TunNative_start(JNIEnv *env, jclass clazz, jint tun_fd, jint socks_port) {
    LOGI("start stub tun_fd=%d socks_port=%d (replace with tun2socks)", tun_fd, socks_port);
    return 0;
}

JNIEXPORT jint JNICALL
Java_com_fp_vpn_TunNative_stop(JNIEnv *env, jclass clazz) {
    LOGI("stop stub");
    return 0;
}