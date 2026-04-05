# multi-headach3
## 第一步
访问 https://靶机地址/

    welcome to my first website!
    ROBOTS is protecting this website!
    But... Why my head is so painful???!!!
由给出内容中robots想到访问robots.txt
访问 https://靶机地址/robots.txt
## 第二步
    User-agent: *
    Disallow: /hidden.php
提示了/hidden.php
访问 https://靶机地址/hidden.php
## 第三步
    ROBOTS is protecting this website!
    But... Why my head is so painful???!!!
    And why you are here again and again?
    Trust me, hidden page is not as simple as you think.
此处再次强调了head painful，因此想到http响应标头
打开开发者工具，打开网络选项卡，可以发现有如下内容
* hidden.php
>状态代码: 307 Temporary Redirect
location: https://靶机地址/hidden.php
non-authoritative-reason: HttpsUpgrades
* hidden.php
>状态代码: 302 Found
content-length: 0
content-type: text/html
date: 标准时间
fl4g: flag{flag值}
location: /index.php
set-cookie: found_hidden=1
x-powered-by: PHP/5.5.9-1ubuntu4.29
* index.php
* favicon.ico 

可以在状态代码为302 Found的hidden.php中找到flag
尝试提交flag，成功