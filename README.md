# 规划

一个人用的日程 / 计划网页应用：周目标、日规划、时间轴日历，手机和电脑都好用，可以添加到 iPhone 主屏幕当 App 用。数据存在你自己的服务器上，多设备实时同步，还能让你的 AI agent 通过 MCP 或 REST 帮你管理日程。

- **前端**：一个 `index.html`，没有构建步骤、没有框架
- **后端**：一个 `server.js`，Node 22+，零依赖
- **数据**：一个 JSON 文件，原子写入，每天自动备份，保留 60 天

## 功能

- **视图**：日 / 2 日 / 3 日 / 周 / 月 / 列表；双指或 Ctrl+滚轮缩放时间轴
- **周目标**：每周几个目标，日程挂到目标下，自动统计进度和时长；目标栏可以隐藏（G 键）
- **规划栏**：「即时」收件箱、「日规划」某天要做的清单、「周规划」；拖进日历就排上时间
- **文件夹**：「即时」里可以建文件夹，原地展开/收起，拖进拖出；打完勾的条目直接从「即时」消失，在「列表 → 已完成」里还能找到
- **归档**：不打算做了的日程和周目标可以归档，留在原处划掉，不算进统计，随时能取消
- **一句话新建**：比如「明天下午3点开会」「周五 9:30-11 写论文」
- **拖动**：在时间轴上拖出一段、在日期头或全天行上拖出全天（横着拖过几天就是连续几天）；移动、改时长、在规划栏和日历之间拖来拖去；改动先在界面上生效、后台保存，不等网络
- **顺延**：把没做完的一键挪到今天或指定日子
- **提醒**：网页推送（iPhone 需要先添加到主屏幕），也可以发到 Webhook；每条可以单独设提前多久，可选每天早上发当天安排
- **深色模式**：跟随系统，也可以手动选
- **登录**：一个密码，每台浏览器登录一次就永久记住
- **给 agent 用**：
  - **MCP**（Streamable HTTP，无状态）：`get_agenda`、`list_items`、`create_item`、`quick_add`、`update_item`、`complete_item`、`delete_item`、`carry_over`、`send_notification`
  - 可选：设了 `PLAN_LEDGER_URL` / `PLAN_LEDGER_TOKEN` 后，同一台机器上另一个服务（比如记账）的 MCP 工具会加上 `ledger_` 前缀并进同一个连接器，agent 只接一个地址
  - **REST**：部署后打开 `/api/docs` 看完整说明
  - 令牌在网页的「设置 → Agent」里生成和撤销，服务器只存哈希

## 目录

```
web/       前端（直接作为静态文件托管）
  index.html            整个应用；里面那段「共享核心逻辑」后端也会读出来用，保证两边算法一致
  sw.js                 Service Worker：显示推送通知
  manifest.webmanifest  添加到主屏幕用
server/
  server.js             后端
  plan.service          systemd 服务
  plan-passwd           设置 / 修改登录密码的小脚本
  nginx.conf.example    nginx 配置示例
tools/
  devproxy.js           本地开发用：静态文件 + 把 /api、/mcp 转给后端
```

## 本地跑起来

```bash
mkdir -p data
PLAN_DATA=./data PLAN_INDEX=./web/index.html node server/server.js passwd   # 先设一个密码
PLAN_DATA=./data PLAN_INDEX=./web/index.html PLAN_ORIGIN=http://127.0.0.1:8765 node server/server.js
node tools/devproxy.js    # 另开一个终端
```

然后打开 http://127.0.0.1:8765 。

## 部署到服务器（Debian / Ubuntu + nginx）

1. 装 Node 22+ 和 nginx，建一个系统用户：`useradd --system --no-create-home plan`
2. 前端放到 `/var/www/plan/`（`web/` 里的所有文件），后端放到 `/opt/plan/server.js`
3. `server/plan.service` 复制到 `/etc/systemd/system/`，把里面的 `PLAN_ORIGIN` 改成你的域名，然后：
   `systemctl daemon-reload && systemctl enable --now plan`
4. `server/plan-passwd` 复制到 `/usr/local/bin/` 并加执行权限，运行一次设密码
5. `server/nginx.conf.example` 改好域名放进 nginx，用 `certbot --nginx` 加 HTTPS（网页推送必须 HTTPS）

环境变量：

| 变量 | 说明 | 默认 |
|---|---|---|
| `PLAN_DATA` | 数据目录（data.json、secrets.json、备份） | `/var/lib/plan` |
| `PLAN_INDEX` | 前端 index.html 的路径 | `/var/www/plan/index.html` |
| `PLAN_PORT` | 后端端口，只听 127.0.0.1 | `8787` |
| `PLAN_ORIGIN` | 站点地址 | `https://plan.example.com` |

## 安全

- 密码用 scrypt 存；登录失败 15 分钟内超过 8 次会暂时锁住
- 登录状态是 HttpOnly Cookie
- agent 令牌只存 SHA-256 哈希，随时可以撤销
- 推送用的 VAPID 密钥第一次启动时自动生成，存在数据目录的 `secrets.json` 里。不要把数据目录提交到任何地方
