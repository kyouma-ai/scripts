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

### 致谢

- `ip_quality_lite` 在体检维度设计上参考了 [xykt/IPQuality](https://github.com/xykt/IPQuality)，所有代码与接口调用均为净室独立实现。
