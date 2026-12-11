# mysql-shop 交付包（队名：bxs）

| 文件 | 说明 |
|---|---|
| `exp_bxs.py` | 利用脚本。单文件、纯 Python 3 标准库（自带 MySQL 协议客户端），默认打 `192.168.100.123:3306` |
| `exp_bxs_howto.md` | exp 使用 / 演示 / 排查说明 |
| `wp.md` | Writeup（漏洞原理、确定性布局、ROP、验证记录） |

```
sha256(exp_bxs.py) = b85f2770a639dbd9f3c9812501720d791779d0b6e0404de42cb447eb29e1b2f3
payload sha256     = e314f8d12474e5a06a55f1f52917ed48e0a9ce9daa03e55c928c3a007ccb298e
```

快速使用（攻击机 192.168.100.128）：

```bash
python3 exp_bxs.py                 # 默认目标 192.168.100.123:3306
python3 exp_bxs.py 192.168.100.123 3306
```

成功后主页为 `pwned by bxs`（12 字节）。可重复执行；已成功时直接退出。
环境异常时兜底：`cd ~/deploy && sudo docker-compose down -v && sudo docker-compose up -d`。
