netwhere  |  Windows x64

双击 demo.cmd 即可体验

请先将 ZIP 全部解压到同一文件夹。演示无需安装 MoonBit、管理员权限或代理软件。
第一组是合成样例。normal.exe 经过 TUN，bound.exe 绕过 TUN。
按 1 或 2 回放脱敏实录。按 3 查询本机路由。按 Q 退出。
演示不启动实时采集，也不会向测试地址发包。

如需查看本机实时流量

在解压目录打开 PowerShell，运行下方命令，确认 Windows 管理员授权。

    .\netwhere.exe install --no-autostart

这会注册采集任务并启动托盘，关闭登录自启。点击开始菜单里的 netwhere 打开窗口。
打开其他应用产生一些流量，等待约 10 秒，再查看“概览”和“明细”。
图形界面需要 Microsoft Edge WebView2 Runtime。离线演示不需要它。
https://developer.microsoft.com/microsoft-edge/webview2/

右键托盘图标选择“退出”会停止采集。保留解压目录，便于以后运行命令和卸载。

    .\netwhere.exe status
    .\netwhere.exe report --today
    .\netwhere.exe uninstall

卸载需要管理员确认，默认保留本机账本。仅运行 demo.cmd 则无需卸载。
账本可能包含进程名、域名和网络地址，请勿公开自己的账本或原始录制。

完整说明 https://github.com/shop1111/netwhere#readme
本项目采用 Apache-2.0，详见 LICENSE。第三方声明见 licenses 目录和 rules\LICENSE.v2fly。
