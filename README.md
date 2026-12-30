# HNU HDJW
A script designed for hdjw.hnu
options:
  -h, --help            show this help message and exit
  --tab {main,kcbx,ggxxk,kzyx,cxxk,fxzy}
                        页签：main 主修 / kcbx 四史创新创业二外 / ggxxk 通识选修 / kzyx 方案外 / cxxk 重修 / fxzy 辅修
  --kch KCH             课程编码，精确匹配，多个用逗号分隔（留空=该页签全部课程）
  --szjylb SZJYLB       通选课类别（仅 ggxxk），默认全部检索，2401 科学探索与技术创新，2402 社会科学与现代社会，2403 艺术审美与表达沟通，2404 中华文化与世界文明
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
