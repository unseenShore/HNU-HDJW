# HNU HDJW
A script designed for hdjw.hnu
```text
usage: hnu_xk_watch_auto.py [-h] [--tab {main,kcbx,ggxxk,kzyx,cxxk,fxzy}] [--kch KCH] [--szjylb SZJYLB]
                            [--campus CAMPUS] [--no-filter-full] [--no-filter-conflict] [--no-filter-restricted]
                            [--cookie-file COOKIE_FILE] [--credentials-file CREDENTIALS_FILE] [--log-file LOG_FILE]
                            [--threads THREADS] [--interval INTERVAL] [--stagger STAGGER] [--start START]
                            [--deadline DEADLINE] [--once] [--dry-run]

HNU 选课监控（自动登录版）：Cookie 失效时用账号密码重新登录并回写 Cookie，过滤已满/冲突/限选，多线程轮询并自动选课。

options:
  -h, --help            show this help message and exit
  --tab {main,kcbx,ggxxk,kzyx,cxxk,fxzy}
                        页签：main 主修 / kcbx 四史创新创业二外 / ggxxk 通识选修 / kzyx 方案外 / cxxk 重修 / fxzy 辅修
  --kch KCH             课程编码，精确匹配，多个用逗号分隔（留空=该页签全部课程）
  --szjylb SZJYLB       通选课类别（仅 ggxxk），默认全部检索，2401 科学探索与技术创新，2402 社会科学与现代社会，2403 艺术审美与表达沟通，2404 中华文
化与世界文明
  --campus CAMPUS       只选该校区，留空字符串=不限校区，默认 主校区
  --no-filter-full      不过滤已满（默认过滤）
  --no-filter-conflict  不过滤时间冲突（默认过滤）
  --no-filter-restricted
                        不过滤限选（默认过滤）
  --cookie-file COOKIE_FILE
  --credentials-file CREDENTIALS_FILE
                        登录凭据文件（username=... / password=...）
  --log-file LOG_FILE
  --threads THREADS     并发查询线程数，默认 4
  --interval INTERVAL   每个线程的轮询间隔秒，默认 1.0
  --stagger STAGGER     线程启动错峰间隔秒，默认 0.25
  --start START         开始运行时间 HH:MM（今天；已过则立即开始）
  --deadline DEADLINE   截止时间 HH:MM（今天），到点退出
  --once                只查询一次并打印结果
  --dry-run             只监控，不提交选课
```

An Example of COOKIE_FILE:
```text
bzb_jsxsd=XXXXXXXXXXXXXXXXXX; SERVERID=XXXXXXXXXXXX

```

An Example of CREDENTIALS_FILE:
```text
username=XXXXXXXXXXXX
password=XXXXXXXXXX

```
