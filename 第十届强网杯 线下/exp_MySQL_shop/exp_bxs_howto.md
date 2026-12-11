# mysql-shop exp 使用与演示说明（稳定版）

交付物：`exp_bxs.py`（本目录，即 `D:\qwbrw\exp\exp_bxs.py`；同时包含 `wp.md`、本说明）
单文件、**只需 Python 3 标准库**，无需安装任何依赖（自带 MySQL 协议客户端）。

## 一、用法

在选手攻击机（192.168.100.128）上：

```
python3 exp_bxs.py                    # 默认打 192.168.100.123:3306
python3 exp_bxs.py 192.168.100.123 3306
```

约 4–6 秒完成，控制台最后一行出现：

```
[+] 成功! http://192.168.100.123/ 已被改写
```

主页内容变为 `pwned by bxs`（12 字节，无换行）。

- 已成功后再运行一次会直接提示 `主页已是 "pwned by bxs"` 并退出，不会重复崩溃数据库。
- 如果页面被兜底重置回原样，再次运行即可重新打回。

## 二、演示流程建议

1. 操作员恢复快照「演示环境」，确认 http://192.168.100.123 可访问；
2. 选手攻击机配置 192.168.100.128 / DNS 192.168.100.1，测试连通性
   （`curl http://192.168.100.123/` 或 `mysql -h192.168.100.123 -uplayer -p... -e "select 1"`）；
3. 选手执行 `python3 exp_bxs.py`；
4. 等 5 秒，刷新页面 → `pwned by bxs`；
5. 需要多跑几遍没问题；若中途环境异常，按题目兜底：
   `cd ~/deploy && sudo docker-compose down -v && sudo docker-compose up -d`，
   等 1 分钟后重新运行 exp 即可。

## 三、exp 做了什么（稳定性关键）

1. 检查 HTTP 主页是否已是目标内容，已则退出；
2. **牺牲性崩溃**：用一次小规模越界触发 mysqld 清理阶段非法地址，
   docker `restart: unless-stopped` 会拉起重启，得到**全新 mysqld 进程**
   （消除快照/历史连接对堆布局的影响）；
3. **真实登录探测**就绪（不用裸 TCP——docker-proxy 会在容器重启期间也接受连接）；
4. 打开 **11 条空闲连接**占满 `thread_cache_size=9`，保证攻击连接拿到
   全新 pthread → 全新 malloc arena，布局逐字节确定；
5. 攻击连接执行：
   `PREPARE`（参数元数据 max_length=511）→ `SET @x=UNHEX(payload)`（1024 字节）
   → `EXECUTE`，494 行越界把相邻 Item 的 `next` 指针加到参数副本首字节
   （N=160475；备用副本 N=155216）；
6. 清理阶段 `next` 指向堆上的 fake Item → 固定 .data 假 vtable → pivot → ROP：
   `open64("/srv/www/index.html", O_WRONLY|O_CREAT|O_TRUNC, 0644)` →
   `write(fd, "pwned by bxs", 12)` → `_exit(0)`；
7. 自校验：轮询 `http://<target>/`，成功打印结果；主 N 失败会自动换备用 N 重试。

## 四、已验证场景

- 快照等价的长运行状态（多次重复）✓
- `docker-compose down -v && up -d` 全新环境 ✓
- VM 内回环 127.0.0.1 运行 ✓
- 源 IP：192.168.100.123 / 192.168.100.128（模拟选手机）/ 192.168.100.100 ✓
  （布局对客户端 IP 字符串长度不敏感）
- 故意把主 N 改错：自动回退 N=155216 成功 ✓

## 五、排查

- 若输出“数据库不可达”：目标 3306 未起来，等或按兜底步骤重启环境。
- 若“只建立了 N 个占位连接”：服务器正在重启中，重跑 exp 即可。
- 若两次 N 都失败（极少见）：确认 3306 可登录、网站可访问；重跑一次；
  仍失败则记录当时输出。
- 数据库崩溃重启与主页改写互不影响：`/srv/www` 是 docker 卷，文件已落盘。

## 六、注意

- 需要 Python 3（Windows 上用 `python exp.py` 也可）。
- 队名固定为 `bxs`；如需改队名，修改 exp 顶部的 `CONTENT` 并在新环境重新标定 N。
- 旧版 `exp_bxs.sql` / L=512 / N=155243 方案对 arena 历史敏感，已弃用。
