# -*- coding: utf-8 -*-
"""应用图标：favicon 抓取/本地缓存/自定义上传。"""
import os

from flask import request, jsonify, Response

import config
import db
from webctx import app, login_required


# 图标抓取代理：存 settings 表（icon_proxy），内网地址不入代码/仓库；为空则直连
def _icon_urlopen(url, timeout=5):
    """通过代理或直连打开 URL。"""
    import urllib.request
    proxy = ''
    try:
        proxy = db.get_setting('icon_proxy', '') or ''
    except Exception:
        pass
    handler = (urllib.request.ProxyHandler({'http': proxy, 'https': proxy})
               if proxy else urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(handler)
    return opener.open(urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'}),
                       timeout=timeout)


# ---------- 应用图标 ----------
# 常见应用名 -> 域名映射（用于抓 favicon）
APP_DOMAIN_MAP = {
    '淘宝': 'taobao.com', '天猫': 'tmall.com', '京东': 'jd.com', '拼多多': 'pinduoduo.com',
    '微信': 'weixin.qq.com', 'QQ': 'im.qq.com', '抖音': 'douyin.com', '快手': 'kuaishou.com',
    '哔哩哔哩': 'bilibili.com', 'B站': 'bilibili.com', '微博': 'weibo.com', '知乎': 'zhihu.com',
    '百度': 'baidu.com', '搜狗': 'sogou.com', '必应': 'bing.com', 'Bing': 'bing.com',
    '支付宝': 'alipay.com', '阿里云': 'aliyun.com', '腾讯云': 'cloud.tencent.com',
    '华为云': 'huaweicloud.com', '网易云音乐': 'music.163.com', 'QQ音乐': 'y.qq.com',
    '爱奇艺': 'iqiyi.com', '腾讯视频': 'v.qq.com', '优酷': 'youku.com', '芒果TV': 'mgtv.com',
    '小红书': 'xiaohongshu.com', '美团': 'meituan.com', '饿了么': 'ele.me', '滴滴': 'didiglobal.com',
    '高德地图': 'amap.com', '百度地图': 'map.baidu.com', '携程': 'ctrip.com', '飞猪': 'fliggy.com',
    'GitHub': 'github.com', 'Google': 'google.com', 'YouTube': 'youtube.com',
    'Zoom': 'zoom.us', '钉钉': 'dingtalk.com', '企业微信': 'work.weixin.qq.com',
    '飞书': 'feishu.cn', 'WPS': 'wps.cn', '迅雷': 'xunlei.com', '百度网盘': 'pan.baidu.com',
    '大众点评': 'dianping.com', '东方财富': 'eastmoney.com', '同花顺': '10jqka.com.cn',
    '招商银行': 'cmbchina.com', '中国银行': 'boc.cn', '建设银行': 'ccb.com',
    '中国农业银行': 'abchina.com', '中国电信': '189.cn', '中国移动': '10086.cn',
    '今日头条': 'toutiao.com', '番茄小说': 'fanqienovel.com', '得物': 'dewu.com',
    '闲鱼': '2.taobao.com', '苏宁易购': 'suning.com', '唯品会': 'vip.com',
    'BOSS直聘': 'zhipin.com', '链家': 'lianjia.com', '向日葵': 'oray.com',
    '夸克': 'quark.cn', 'UC浏览器': 'uc.cn', '小米': 'mi.com', 'OPPO': 'oppo.com',
    'vivo': 'vivo.com', '应用宝': 'appstore.qq.com', '360': '360.cn',
    '喜马拉雅': 'ximalaya.com', '叮咚买菜': 'dingdongmaicai.com',
    'Soul': 'soulapp.cn', 'TapTap': 'taptap.cn', '一点资讯': 'yidianzixun.com',
    '阿里巴巴': 'alibaba.com', 'Outlook': 'outlook.com', 'Apple': 'apple.com',
    'APP_Store': 'apple.com', '微软': 'microsoft.com', 'Microsoft': 'microsoft.com',
    'Office': 'office.com', '华为': 'huawei.com', '腾讯文档': 'docs.qq.com',
    '腾讯地图': 'map.qq.com', '腾讯课堂': 'ke.qq.com', '腾讯新闻': 'news.qq.com',
    '腾讯游戏': 'game.qq.com', 'QQ电脑管家': 'pcmgr.qq.com', 'QQ空间': 'qzone.qq.com',
    'QQ邮箱': 'mail.qq.com', '腾讯bugly': 'bugly.qq.com',
    '幻电科技': 'bilibili.com', 'Tanx': 'tanx.com', 'CNZZ': 'cnzz.com',
    '友盟': 'umeng.com', '极光': 'jpush.cn', '个推': 'getui.com',
    'Wago': 'wago.com', 'Google翻译': 'translate.google.com',
}

# 前缀匹配：应用名以这些开头时，用对应域名（覆盖"腾讯流量""百度公共流量"等变体）
APP_PREFIX_MAP = [
    ('腾讯', 'qq.com'),
    ('百度', 'baidu.com'),
    ('字节跳动', 'bytedance.com'),
    ('抖音', 'douyin.com'),
    ('华为', 'huawei.com'),
    ('小米', 'mi.com'),
    ('OPPO', 'oppo.com'),
    ('vivo', 'vivo.com'),
    ('微信', 'weixin.qq.com'),
    ('QQ', 'qq.com'),
    ('阿里', 'alibaba.com'),
    ('平安', 'pingan.com'),
    ('同花顺', '10jqka.com.cn'),
    ('证券', 'eastmoney.com'),
]


def _resolve_domain(app_name):
    """根据应用名解析对应域名，用于抓 favicon。"""
    if app_name in APP_DOMAIN_MAP:
        return APP_DOMAIN_MAP[app_name]
    for prefix, domain in APP_PREFIX_MAP:
        if app_name.startswith(prefix):
            return domain
    if '.' in app_name:
        return app_name
    return None


# 直接指定图标 URL（用于 favicon 不在根目录的站点）
APP_ICON_URL = {
    '微信': 'https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico',
    '企业微信': 'https://res.wx.qq.com/op_res/wxwork_512.png',
    '微信小程序': 'https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico',
    '微信-发送图片': 'https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico',
    '微信-多媒体聊天': 'https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico',
    '微信钱包支付': 'https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico',
    '微信视频号': 'https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico',
    '微信-接收文件': 'https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico',
    '微信-接收图片': 'https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico',
    '京东': 'https://www.jd.com/favicon.ico',
    '阿里云': 'https://img.alicdn.com/tfs/TB1_ZXuNcfpK1RjSZFOXXa6nFXa-32-32.ico',
}


@app.route('/app_icon/<path:app_name>')
@login_required
def app_icon(app_name):
    import os
    icon_dir = os.path.join(config.BASE_DIR, 'static', 'icons')
    os.makedirs(icon_dir, exist_ok=True)
    # 文件名安全化
    safe = app_name.replace('/', '_').replace('\\', '_').replace(':', '_')
    local = os.path.join(icon_dir, safe + '.png')

    # 透明 1x1 PNG 兜底
    import base64
    transparent = base64.b64decode(
        'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==')

    if os.path.exists(local) and os.path.getsize(local) > 100:
        with open(local, 'rb') as f:
            data = f.read()
        # ICO 文件 magic: 00 00 01 00
        mime = 'image/x-icon' if data[:4] == b'\x00\x00\x01\x00' else 'image/png'
        return Response(data, mimetype=mime)

    # 尝试抓 favicon
    # 1. 先查直接指定的图标 URL
    direct_url = APP_ICON_URL.get(app_name)
    if not direct_url:
        # 前缀匹配
        for prefix, url in APP_ICON_URL.items():
            if app_name.startswith(prefix):
                direct_url = url
                break
    if direct_url:
        try:
            with _icon_urlopen(direct_url, timeout=5) as resp:
                data = resp.read()
            if len(data) > 100:
                magic = data[:4]
                if magic in (b'\x00\x00\x01\x00', b'\x89PNG') or data[:2] in (b'\xff\xd8', b'GI'):
                    with open(local, 'wb') as f:
                        f.write(data)
                    mime = 'image/x-icon' if magic == b'\x00\x00\x01\x00' else 'image/png'
                    return Response(data, mimetype=mime)
        except Exception:
            pass

    # 2. 再试标准 /favicon.ico
    domain = _resolve_domain(app_name)
    if domain:
        try:
            for proto in ['https', 'http']:
                try:
                    url = f'{proto}://{domain}/favicon.ico'
                    with _icon_urlopen(url, timeout=5) as resp:
                        data = resp.read()
                    if len(data) > 100:
                        # 校验是图片：ICO(00 00 01 00) 或 PNG(89 50 4E 47) 或 JPEG(FF D8) 或 GIF(47 49)
                        magic = data[:4]
                        if magic in (b'\x00\x00\x01\x00', b'\x89PNG') or data[:2] in (b'\xff\xd8', b'GI'):
                            with open(local, 'wb') as f:
                                f.write(data)
                            mime = 'image/x-icon' if magic == b'\x00\x00\x01\x00' else 'image/png'
                            return Response(data, mimetype=mime)
                except Exception:
                    continue
        except Exception:
            pass

    return Response(transparent, mimetype='image/png')


@app.route('/api/app_icon/<path:app_name>', methods=['POST'])
@login_required
def api_app_icon_upload(app_name):
    """上传/更换某应用的自定义图标。文件保存到 static/icons/<safe>.png，
    即 /app_icon/ 使用的同一缓存目录；保存后自动缓存，后续展示自动使用。"""
    import os
    f = request.files.get('file')
    if not f:
        return jsonify({'ok': False, 'error': '未收到文件'}), 400
    data = f.read()
    if not data:
        return jsonify({'ok': False, 'error': '文件为空'}), 400
    if len(data) > 2 * 1024 * 1024:
        return jsonify({'ok': False, 'error': '图片过大（限 2MB）'}), 400
    # 按文件头校验图片类型：PNG/JPG/GIF/ICO/WEBP
    sig = data[:8]
    valid = (sig.startswith(b'\x89PNG\r\n\x1a\n') or
             sig.startswith(b'\xff\xd8') or
             sig.startswith(b'GIF8') or
             sig.startswith(b'\x00\x00\x01\x00') or
             (sig[:4] == b'RIFF' and data[8:12] == b'WEBP'))
    if not valid:
        return jsonify({'ok': False,
                        'error': '不是有效的图片文件（支持 PNG/JPG/GIF/ICO/WEBP）'}), 400
    icon_dir = os.path.join(config.BASE_DIR, 'static', 'icons')
    os.makedirs(icon_dir, exist_ok=True)
    safe = app_name.replace('/', '_').replace('\\', '_').replace(':', '_')
    local = os.path.join(icon_dir, safe + '.png')
    with open(local, 'wb') as fh:
        fh.write(data)
    # 记录缓存（供后续展示与匹配使用；失败不影响上传）
    try:
        db.init_icons()
        db.set_icon_path(app_name, safe + '.png')
    except Exception:
        pass
    return jsonify({'ok': True, 'name': app_name})
