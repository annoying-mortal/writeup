
# WEEK1 WEB WRITE UP
## 别笑，你也过不了第二关
1. 进入开发者工具
2. 阅读js代码发现通关第一关需要score>=30；通关第二关需要score>=1000000
3. 进入第一关，在控制台更改变量值`score=30`
4. 进入第二关，在控制台更改变量值`score=1000000`
5. 获得flag，尝试提交，成功
---
## 黑客小W的故事（1）
访问http://靶机地址/ 自动进入第一关
### 第一关：骨钉大师——奥罗的考验
#### 方法1（常规）
1. 过剧情，要求我们收集吉欧（圣巢的通用货币），单击<button>出门左转</button> 跳转http://靶机地址/hunt
2. 进入小游戏，发现有<button>提示</button>，单击进入https://靶机地址/hint_OroHelpsYou
3. 看到提示：抓包，需要抓包，选择使用**BurpSuite**继续完成后续内容
4. 打开bp软件,进入<button>Proxy</button>选项卡，单击<button>Intercept off</button>，使其变成<button>Intercept on</button>，开始拦截请求；单击<button>Open browser</button>打开浏览器，然后重复上述步骤，回到关卡
5. 单击图片中怪物，bp截获POST请求，发现请求体为：
   >{"count":1}
   
   单击<button>Forward</button>通过请求，界面返回
   >当前的吉欧数量16    
   >还差784吉欧就能买剑技了

   可知单击1次使吉欧+16，一共需要800吉欧，即单击50次
6. 单击图片中怪物，bp截获POST请求，更改请求体为：
   >{"count":50}

   通过请求，返回：
   >哦豁，吉欧够了，那我就把剑技教给你吧

   关闭拦截请求，自动跳转到第二关http://靶机地址/Level2_mato

#### 方法2
1. 进入http://靶机地址/hunt
2. 进入开发者工具，在元素(Elements)选项卡阅读js代码，可以发现当单击图片中怪物时，会执行
    
        fetch('/hunt', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Cookie': document.cookie
            },
            body: JSON.stringify({ "count": 1})
        })
3. 进入控制台(Console)选项卡，输入js代码：
    
        fetch('/hunt', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Cookie': document.cookie
            },
            body: JSON.stringify({ "count": 50})
        })
4. 刷新界面，自动跳转第二关http://靶机地址/Level2_mato

#### 方法3
手动或连点器点击图片直到吉欧达到800（？）


### 第二关：骨钉大师——马托的考验
1. 过剧情，要求从蘑菇先生处拿到骨钉，提示直接跟蘑菇先生提**guding**，单击<button>与蘑菇先生对话</button>，跳转http://靶机地址/talkToMushroom
2. 点击<button>与蘑菇先生交谈</button>，出现看不懂的语言，发现有<button>提示</button>，单击进入https://靶机地址/hint_MatoHelpsYou 
3. 提示需要在**GET参数**的**shipin**里传入 **蘑菇孢子(mogubaozi)**，单击<button>与蘑菇先生对话</button>，回到关卡，然后访问http://靶机地址/talkToMushroom?shipin=mogubaozi ; 再次点击<button>与蘑菇先生交谈</button>，出现如下内容：
   >哦你好啊……
   >你想对我说什么呢？用 POST 的方法告诉我吧

4. 使用**hackbar**发送**POST**请求，单击<button>LOAD</button>载入当前网页，单击<button>Use POST method</button>选择POST方法，因为需要骨钉，所以请求体处为（Body）**guding=guding**；发送完，再次点击<button>与蘑菇先生交谈</button>，出现如下内容：
   >哦，你是说骨钉吗？
   >这个骨钉我有大用，你得帮我点忙
   >这样吧，你用 DELETE 的方法把我身上的虫子(chongzi)都弄掉，我就把骨钉给你
5. 使用bp开启拦截请求，继续用hackbar发送请求，因为要删除虫子，请求体**chongzi=chongzi**，在bp拦截下的请求中将**POST**改为**DELETE**，通过请求；再次点击<button>与蘑菇先生交谈</button>，出现如下内容：
   >哦，谢谢你把虫子都弄掉了
   >你想要什么回报吗？
   
   意识到chongzi和guding需要同时请求
6. 继续用hackbar发送请,将请求体改为**guding=chongzi**，或者**chongzi=guding**，返回如下内容：
   >你已经帮我把虫子弄掉了，我把骨钉给你吧，你可以回去找那个大家伙了（/Level2_END）
7. 访问http://靶机地址/Level2_END，过剧情进入第三关http://靶机地址/Level3_Sh3O

## 第三关：骨钉大师——席奥的考验
1. 过剧情，点击<button>席奥的考验</button>进入关卡http://靶机地址/Level3_SheoChallenge
2. 界面显示：
   >你的旋风斩(CycloneSlash)呢？使出来吧！

   发现有<button>提示</button>，单击进入https://靶机地址/hint_DingziHelpsYou
3. 提示需要表明来历，可以通过**User-Agent**，返回关卡，继续使用hackbar，首先LOAD当前网页，更改User-Agent为CycloneSlash/1.0，发送请求，返回如下内容：
   >这是什么陈词滥调的旋风斩(CycloneSlash)，让我看看最新的！
4. 更改User-Agent为CycloneSlash/2.0，发送请求，返回如下内容：
   >你的冲锋斩(DashSlash)呢？使出来吧！
5. 更改User-Agent为CycloneSlash/2.0 DashSlash/1.0，发送请求，返回如下内容：
   >太慢了，根本没有用！
6. 逐渐增加DashSlash/1.0直至DashSlash/5.0，返回如下内容：
   >不错不错，你的剑技已经很厉害了！去找我的师傅吧，他会将你打磨成一个真正的战士
   >/Level4_Sly
7.访问https://靶机地址/Level4_Sly ，进入下一关

### 第四关：Sly
进入第四关，界面显示flag，提交验证，成功

---
## 我真得控制你了
访问http://靶机地址/
### 第一关
1. 发现按钮被禁用，尝试打开开发者工具，发现右键、F12、ctrl+shift+i均被禁用；此处以chrome为例，可以通过以下几种方式打开开发者工具
   #### 方法1
   先访问其它网页（如 www.baicu.com）,打开开发者工具，再通过地址栏访问http://靶机地址/
   #### 方法2
   单击右上角三点按钮（自定义以及控制Google Chrome），根据下图提示打开

   <img src="control.png" alt="开发者工具" style="width: 300px; height: auto;">
   
   #### 方法3
   ctrl+shift+c(检查)
2. 阅读js代码发现需要提交表单才能进入下一关，但是js代码被保护；在如下内容中有：
   
        document.getElementById('accessButton').addEventListener('click', function() {
            if (!document.getElementById('shieldOverlay')) {
                document.getElementById('nextLevelForm').submit();
            }
        });
所以只需要在控制台运行如下代码即可到达下一关http://靶机地址/weak_password.php `document.getElementById('nextLevelForm').submit();`


### 第二关
<img src="weak.png" alt="开发者工具" style="width: 300px; height: auto;">

如图提示弱口令

使用bp进行弱口令字典爆破

发现用户名为admin密码为111111即可通关，进入下一关http://靶机地址/portal.php


### 第三关
阅读php代码，可知我们需要传一个参数名为newstar的参数，该参数不能是数组，不能只有数字和空格，必须有*()~/几种之一，最后结果必须等于2025
所以可用**newstar**的值包括但不限于：
* 1*2025
* (2025)
* ~~2025
* 2025/1
* ……
  
访问http://靶机地址/portal.php?newstar=2025*1 即可获得flag，尝试提交，成功

---

## 宇宙的中心是php
访问http://靶机地址/
### 第一关
打开开发者工具（ctrl+shift+i），在元素(Elements)选项卡中直接可以看到提示\<!--s3kret.php-->,访问http://靶机地址/s3kret.php 进入下一关
### 第二关
显示内容

    <?php
    highlight_file(__FILE__);
    include "flag.php";
    if(isset($_POST['newstar2025'])){
        $answer = $_POST['newstar2025'];
        if(intval($answer)!=47&&intval($answer,0)==47){
            echo $flag;
        }else{
            echo "你还未参透奥秘";
        }
    }
阅读php代码可知，需要传一个**POST**参数，参数名：**newstar2025**，参数值需要满足，默认进制不等于47，但是自动转换进制后=47，即不用十进制传参。
易知47的16进制为0x2f，使用hackbar发送POST请求请求体为**newstar2025=0x2f**，即可获得flag，尝试提交，成功

---

## multi-headach3
### 第一步
访问 https://靶机地址/

    welcome to my first website!
    ROBOTS is protecting this website!
    But... Why my head is so painful???!!!
由给出内容中robots想到访问robots.txt
访问 https://靶机地址/robots.txt
### 第二步
    User-agent: *
    Disallow: /hidden.php
提示了/hidden.php
访问 https://靶机地址/hidden.php
### 第三步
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

---

## strange_login
题目内容：我当然知道1=1了！？
### 方法1
访问 https://靶机地址/ 出现如下界面：
![初始界面](sql1.png)
在登录界面提示：1=1，想到sql注入
尝试经典的
>**用户名**为 **' OR '1'='1**
>**密码**为 **' OR '1'='1**

或者根据

    提示：尝试以管理员身份登录查看特殊内容

>**用户名**为**admin' OR '1'='1--**，admin(管理员)
>**密码**任意取值

发现都能成功登录，获得flag内容😏，尝试提交，成功