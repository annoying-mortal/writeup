# 宇宙的中心是php
访问http://靶机地址/
## 第一关
打开开发者工具（ctrl+shift+i），在元素(Elements)选项卡中直接可以看到提示\<!--s3kret.php-->,访问http://靶机地址/s3kret.php 进入下一关
## 第二关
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