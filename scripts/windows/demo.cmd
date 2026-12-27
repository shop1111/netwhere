@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 1
for /f "tokens=2 delims=:" %%P in ('chcp') do set "oldcp=%%P"
chcp 65001 >nul
set "rc=0"
echo.
echo   netwhere   /   Windows x64   /   离线回放
echo   使用随包样例，无需管理员权限，不启动采集、不发送网络请求。
echo.
echo   同一目标 203.0.113.7:443，为什么一条连接绕过了 TUN？
echo.
.\netwhere.exe verify testdata\scenarios\no-api.manifest.json
if not "%errorlevel%"=="0" goto failed
echo.
echo   normal.exe 使用隧道地址。问号表示无法确认代理节点。
echo   bound.exe 使用物理网卡地址。bound-off-tun 表示源地址与隧道路由不符。

:menu
echo.
echo   [1] 查看三种代理内核的日志判定    [2] 查看无日志时的 TCP 推断
echo   [3] 查询本机到 1.1.1.1 的路由     [Q] 退出
%SystemRoot%\System32\choice.exe /c 123Q /n /m "  请选择 1 / 2 / 3 / Q  "
if errorlevel 4 goto done
if errorlevel 3 goto route
if errorlevel 2 goto tcp
if errorlevel 1 goto logs
goto done

:logs
echo.
echo   DIRECT 表示内核直连，via-x 等标签表示代理出站，bypass 表示绕过内核。
.\netwhere.exe verify testdata\scenarios\auto-logs.manifest.json
if not "%errorlevel%"=="0" goto failed
goto menu

:tcp
echo.
echo   inferred 表示根据 TCP 事件推断的出口，不计入已确认的节点用量。
.\netwhere.exe verify testdata\scenarios\tcp-evidence.manifest.json
if not "%errorlevel%"=="0" goto failed
goto menu

:route
echo.
echo   下面使用本机当前的 Windows 路由表，只预测入口，不向目标发包。
.\netwhere.exe path 1.1.1.1 --no-controller
goto menu

:failed
set "rc=1"
echo   回放失败。请先将 ZIP 全部解压，保留 netwhere.exe 和 testdata 目录。
pause
:done
if defined oldcp chcp %oldcp% >nul
popd
exit /b %rc%
