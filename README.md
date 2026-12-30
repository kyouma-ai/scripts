# scripts

个人自开发插件与脚本仓库。

## 目录结构

```text
scripts/
├── loon/
│   ├── plugins/          # Loon 插件 (.lpx)
│   └── scripts/          # Loon 脚本 (.js)
├── .gitattributes
├── .gitignore
└── README.md
```

## Loon 插件

| 插件名称 | 简介 | Raw 订阅地址 | 一键安装 |
| --- | --- | --- | --- |
| IP 质量简易检测 | 检测节点出口 IP 基础信息、原生/广播属性、IP 类型（家宽/移动蜂窝/机房）、多源风险评分与地区一致性（IPPure / Net.Coffee / ProxyCheck / ip-api.com），并支持并发实测 Claude / ChatGPT / Gemini / Grok 真实解锁状态 | [ip_quality_lite.lpx](https://raw.githubusercontent.com/kyouma-ai/scripts/main/loon/plugins/ip_quality_lite.lpx) | [导入 Loon](https://www.nsloon.com/openloon/import?plugin=https%3A%2F%2Fraw.githubusercontent.com%2Fkyouma-ai%2Fscripts%2Fmain%2Floon%2Fplugins%2Fip_quality_lite.lpx) |
| 联通余量查询 (Home接口) | 抓取中国联通 App 首页 `queryUserInfoSeven` 接口凭据，定时查询剩余流量、话费、语音与积分，支持低流量阈值预警与凭据失效提醒去重 | [unicom_flow.lpx](https://raw.githubusercontent.com/kyouma-ai/scripts/main/loon/plugins/unicom_flow.lpx) | [导入 Loon](https://www.nsloon.com/openloon/import?plugin=https%3A%2F%2Fraw.githubusercontent.com%2Fkyouma-ai%2Fscripts%2Fmain%2Floon%2Fplugins%2Funicom_flow.lpx) |
| 115 积分签到 | 捕获 115 App 积分签到接口 `points_sign` 凭据，动态生成签名并定时执行每日积分签到，支持今日已签到识别与凭据失效提醒去重 | [115_points_sign.lpx](https://raw.githubusercontent.com/kyouma-ai/scripts/main/loon/plugins/115_points_sign.lpx) | [导入 Loon](https://www.nsloon.com/openloon/import?plugin=https%3A%2F%2Fraw.githubusercontent.com%2Fkyouma-ai%2Fscripts%2Fmain%2Floon%2Fplugins%2F115_points_sign.lpx) |

### 致谢

- `ip_quality_lite` 在体检维度设计上参考了 [xykt/IPQuality](https://github.com/xykt/IPQuality)，所有代码与接口调用均为净室独立实现。
