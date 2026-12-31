meshlan（原型预发布版）

安装：双击 meshlan，会打开“终端”窗口，输入这台 Mac 的登录密码即可。

第一次打开时，macOS 会提示无法验证开发者，因为这个程序没有 Apple 开发者证书：
  1. 双击 meshlan，在提示里点“完成”（不要点“移到废纸篓”）
  2. 打开“系统设置 > 隐私与安全性”，在页面下方点“仍要打开”
  3. 再确认一次并输入密码

如果没有“仍要打开”，把 meshlan 拖到“应用程序”，然后在“终端”里运行：
  xattr -dr com.apple.quarantine /Applications/meshlan.app

安装后它是系统服务，开机自动启动。以后在“终端”里运行 meshlan 即可打开向导。卸载：meshlan uninstall
