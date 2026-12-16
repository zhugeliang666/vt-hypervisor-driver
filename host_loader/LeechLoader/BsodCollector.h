#pragma once
#include <string>

// ============================================================
// 宿主机蓝屏 Minidump 自动扫描与流式上报模块（纯静态类）
// ============================================================
class BsodCollector
{
public:
    // 在收到有效 API 基址后异步启动一次宿主机 BSOD 配置检测与 Minidump 扫描上传
    static void Start(const std::string &apiBase,
                      const std::string &cardKey,
                      const std::string &hwid,
                      const std::string &appVersion);

    // 优雅停止后台线程（毫秒级中断在飞网络 I/O 与分块压缩循环）
    static void Shutdown();
};
