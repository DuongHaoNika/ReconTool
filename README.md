# ReconTool

Dashboard recon chạy Docker: chương trình/scope → subdomain → DNS/HTTP → screenshot → URL/endpoint → kiểm tra tùy chọn → so sánh thay đổi. Có giao diện Sáng/Tối, tiếng Việt, hỗ trợ desktop/mobile.

## Khởi chạy

```powershell
# Lần đầu; giữ nguyên .env nếu đã cấu hình trước đó.
Copy-Item .env.example .env
docker compose up -d --build
```

Mở http://localhost:8000. Nếu Docker báo `ports are not available` (Windows giữ cổng 8000), đặt `RECON_PORT=18000` trong `.env`, chạy lại `docker compose up -d` và mở http://localhost:18000. Nếu máy chủ yêu cầu token, nhập `APP_TOKEN` trong **Kết nối dữ liệu → Access token → Kết nối lại**. API key SecurityTrails/Shodan cấu hình trong `.env`, không gửi về trình duyệt. Access token chỉ giữ trong bộ nhớ trang; lựa chọn giao diện lưu riêng trong localStorage.

## Các trang và URL

| URL | Chức năng |
| --- | --- |
| `/home` | Tổng quan, thống kê tài sản, biểu đồ hoạt động và phiên gần đây |
| `/subdomains` | Tạo phiên, chọn chương trình/scope và công cụ |
| `/history` | Lịch sử, tìm/lọc phiên và mở kết quả |
| `/connections` | Nhập token, xem API key đã cấu hình và trạng thái công cụ/dịch vụ |
| `/results/{job_id}` | Tài sản và tiến độ của một phiên |
| `/results/{job_id}/map` | Phân tích phiên: tín hiệu, ma trận / ô khối / bản đồ 3D và biểu đồ |
| `/results/{job_id}/endpoints` | Endpoint của phiên |
| `/results/{job_id}/findings` | Findings của phiên |
| `/results/{job_id}/gallery` | Ảnh của phiên |
| `/results/{job_id}/changes` | Thay đổi giữa các phiên |
| `/results/{job_id}/subdomains/{hostname}` | Kết quả của một subdomain |

Thanh điều hướng có bốn mục: **Quét mới** (`/subdomains`), **Tổng quan** (`/home`), **Phiên quét** (`/history` và mọi trang kết quả), **Kết nối** (`/connections`, kèm trạng thái máy chủ).

**Phân tích** giúp chọn host nên xem trước:

- **Tín hiệu:** finding, CNAME treo (dịch vụ có thể đăng ký lại tên), CNAME hỏng, CVE theo IP, lộ IP nội bộ, tên quản trị/thử nghiệm, 401/403, 5xx, tham số, tài sản mới, chỉ có HTTP. Mỗi tín hiệu có trọng số trong `app/static/insights.js`; điểm chỉ là gợi ý thứ tự, không phải lỗ hổng đã xác nhận. Điểm này tính trên trình duyệt và tách biệt với điểm của bước Ưu tiên / tham số.
- **Bị WAF chặn:** khi từ 10 host và từ 30% host web trở lên chỉ trả 403/429, phiên hiện cảnh báo, các 403 đó không cộng điểm và quét sâu bỏ qua những host này (trừ host bạn tự chọn).
- **Thứ tự quét sâu:** host trả 2xx trước, rồi 401/chuyển hướng nội bộ, lỗi, cuối cùng là host chỉ chuyển hướng ra ngoài. Mỗi host được một URL trước khi host nào có URL thứ hai. Logic ở `app/targets.py`.
- **Đánh dấu và ghi chú:** mỗi host có trạng thái *Chưa xem / Đang xem / Có lỗi / Bỏ qua* và một ghi chú tự lưu. Dữ liệu lưu theo hostname nên giữ nguyên khi quét lại hoặc xóa phiên. Host bỏ qua được ẩn khỏi tab Phân tích. Khi xuất, chọn cột *Đánh dấu* / *Ghi chú của bạn*; báo cáo đầy đủ không kèm ghi chú.
- **Kiểu hiển thị:** trình duyệt nhớ kiểu chọn lần cuối. Bộ lọc và host đang chọn được giữ khi đổi kiểu.
  - **Ma trận** (mặc định): mỗi hàng là một host xếp theo điểm, mỗi cột là một tín hiệu. Bấm tên cột để lọc.
  - **Ô khối:** mỗi khối là một nhóm, mỗi ô là một host, màu theo trạng thái. Nhóm rất nhỏ được nới khối cho dễ đọc; số lượng xem theo số ô.
  - **3D:** bản đồ tương tác, cần WebGL.
- **Bản đồ 3D:** mặc định xem theo mức ưu tiên (cao, to và gần tâm là nên xem trước; mỗi múi là một lý do). Có thể chuyển sang cụm IP, CNAME hoặc công nghệ. Host không phân giải và không có tín hiệu được ẩn sẵn.
- **Biểu đồ:** phễu khám phá, mã HTTP, loại host, IP dùng chung, công nghệ, nguồn. Bấm một cột để lọc bản đồ, danh sách và các biểu đồ còn lại.

Khi trình duyệt không có WebGL, nút 3D bị tắt và hai kiểu 2D vẫn dùng được. Danh sách, ma trận và biểu đồ dùng được bằng bàn phím. Three.js 0.180.0 nằm trong `app/static/vendor/three`, chỉ tải khi cần. Kiểm tra logic: `node --test tests/insights.test.mjs`; kiểm tra giao diện: `python scripts/map_smoke.py`.

Trang gốc `/` chuyển đến `/home`. Có thể copy URL, mở tab mới, tải lại trực tiếp hoặc dùng Back/Forward. Điều hướng nội bộ giữ token trong bộ nhớ trang; tải lại/mở tab mới cần nhập token nếu máy chủ yêu cầu. Khi mở URL được chia sẻ rồi đến Kết nối để nhập token, hệ thống quay lại URL ban đầu sau khi kết nối thành công. Chuyển trang chỉ đọc dữ liệu đã lưu, không tự khởi chạy quét.

Trang chủ lấy thống kê thật từ `GET /api/dashboard?days=30`, tự làm mới mỗi 60 giây khi đang mở. Biểu đồ hỗ trợ 7/30/90 ngày, chuyển giữa số phiên và tài sản mới; di chuột hoặc dùng Tab để xem từng ngày (UTC). Các thẻ tổng, trạng thái và công nghệ dùng snapshot completed/partial mới nhất theo tên miền/chương trình, khử trùng lặp hostname và endpoint giữa các snapshot; không cộng dồn mọi lần quét. Bộ lọc ngày chỉ áp dụng cho biểu đồ hoạt động. Bấm tên miền trong danh sách phiên gần đây để mở kết quả.

Build đầu tải nhiều Go modules và Chromium, có thể mất nhiều phút. Bản cập nhật dùng lại cache. Katana cần CGO và C compiler; binary được liên kết tĩnh để chạy trong image Python Debian.

## Sử dụng

Khi bấm **Xuất kết quả** hoặc **Xuất subdomain**, chọn **Bảng tùy chỉnh** để tick các cột cần lấy, lọc **Web phản hồi** hoặc trạng thái khác và chọn thứ tự xuất. Các định dạng XLSX/TXT/CSV/PDF/JSON đều dùng cùng bộ lọc/cột. Bảng tùy chỉnh không kèm sheet hoặc dataset khác; JSON trả mảng bản ghi với đúng các trường đã chọn. **Báo cáo đầy đủ** giữ nội dung báo cáo như trước. Bộ lọc xuất độc lập với ô tìm kiếm; lọc endpoints/findings dựa trên trạng thái subdomain sở hữu dữ liệu. Bộ lọc không có kết quả vẫn có thể xuất file rỗng với tiêu đề cột.

Danh sách subdomain có menu **Sắp xếp subdomain** và nút ở tiêu đề **TRẠNG THÁI**. Bấm tiêu đề để chuyển giữa Web phản hồi trước, Web phản hồi sau và Hostname A–Z; trong cùng trạng thái luôn sắp theo hostname. Thao tác chỉ sắp xếp dữ liệu đã lưu, không chạy lại kiểm tra.

API export hỗ trợ `columns=hostname,status`, `status=web_alive` và `sort=hostname|status_asc|status_desc`. Không truyền `columns` để giữ chế độ báo cáo đầy đủ cũ. API `GET /api/jobs/{id}/export-fields?dataset=assets` trả danh sách cột và số subdomain theo trạng thái; cả hai API hỗ trợ `host` cho báo cáo riêng một hostname.

Bản nâng cấp recon bổ sung JS/Forms, URL HEAD, TCP ports và Ưu tiên/tham số; xem [đánh giá và giới hạn](docs/recon-review.md). Amass, puredns/dnsgen, Arjun và workflow Param Miner/Burp đã có [hướng dẫn riêng](docs/advanced-recon.md). Mở kết quả một subdomain và bấm **Phân tích dữ liệu đã lưu** để nhóm route/tham số mà không quét lại.

1. Tạo **Chương trình / Scope** bằng nút `+`: tên, nền tảng, link brief, include/exclude, cổng HTTP cho phép, tốc độ và header nhận diện researcher.
2. Nhập tên miền gốc, chọn nguồn Subfinder/crt.sh/SecurityTrails; có thể thêm hostname thủ công.
3. Chọn các bước **Pipeline** rồi bắt đầu. dnsx/httpx được chọn mặc định khi binary có sẵn; screenshot, Katana, gau, Nuclei và ffuf là tùy chọn.
4. Theo dõi tiến độ từng bước. Có thể **Dừng**, kiểm tra một dòng, nhiều dòng hoặc tất cả. Lựa chọn công cụ hiện tại được áp dụng cho lần kiểm tra tiếp theo.
5. Xem các tab **Tài sản / Ảnh / Endpoints / Findings / Thay đổi**. Công cụ lỗi sẽ ghi rõ bước lỗi; dữ liệu bước khác vẫn giữ. `partial` là phiên hoàn tất một phần.

Cột **Kết quả** trên mỗi dòng tóm tắt số phản hồi HTTP, endpoint, findings và ảnh của đúng hostname đó. Bấm **Xem kết quả** để mở trang riêng của subdomain, xem DNS/CNAME, HTTP, công nghệ, endpoint, findings, ảnh và lỗi. Khi kiểm tra một hostname, hệ thống chuyển tới trang đó và tự cập nhật khi job chạy. Trạng thái/count của các bước pipeline thuộc lượt kiểm tra gần nhất; giao diện ghi rõ nếu lượt đó gồm nhiều hostname hoặc không bao gồm hostname đang xem. Dữ liệu hiển thị có thể gồm kết quả đã lưu từ lượt trước, kèm thời điểm kiểm tra.

Trang kết quả subdomain có nút **Xuất subdomain**, chọn toàn bộ kết quả hoặc Endpoints/Findings/Thay đổi và định dạng XLSX/TXT/PDF/JSON/CSV. Backend lọc theo hostname (query `host` trên API export), trả 404 nếu hostname không có trong phiên. Báo cáo không gộp dữ liệu hostname khác hoặc count của các bước chạy chung. XLSX/JSON giữ các dataset liên quan; TXT/CSV/PDF ở chế độ toàn bộ kết quả cũng kèm endpoint/findings/thay đổi. Ảnh vẫn lưu riêng. Cột URL trong bảng endpoint của subdomain chiếm 50%; màn hình nhỏ có thể cuộn ngang.
6. **Quét lại** tạo phiên mới cho cùng domain để so sánh với phiên hoàn tất trước đó. Kiểm tra lại trong phiên cũ vẫn cập nhật phiên đó.
7. Đặt lịch 6h/24h/7 ngày từ chương trình đã chọn. Lịch tự động chỉ dành cho recon; Nuclei/ffuf chạy thủ công. Có thể xóa lịch trong giao diện.

Không chọn chương trình thì scope mặc định là domain gốc và `*.domain`, cổng 80/443, tốc độ 2 request/s. Không tự tải scope từ Bugcrowd/Intigriti; nhập quy tắc từ brief bạn được quyền truy cập. Chỉ kiểm tra tài sản được phép.

### Phiên dài và chạy tiếp

- `dnsx`, `httpx`, `gau`, `katana`, `nuclei` và `ffuf` chạy theo lô nhỏ, lưu sau mỗi lô. Lô hết giờ vẫn giữ phần đã có; phần chưa xong được ghi ở trạng thái **một phần**.
- **Timeout / lô** là mức tối thiểu cho mỗi lần gọi công cụ. Lô lớn tự được cấp thêm thời gian theo số host và tốc độ của chương trình. Tốc độ request không đổi. Riêng `katana` dành tối đa 60 giây mỗi trang, `gau` tối đa 90 giây mỗi host.
- `httpx` bỏ qua host không có DNS. Số host bỏ qua ghi trong chi tiết của bước.
- **Chạy tiếp** (`POST /api/jobs/{id}/resume`) dùng cho phiên gián đoạn, đã dừng, lỗi hoặc một phần: giữ host và bước đã xong, chỉ làm phần còn lại. Tiến độ lưu ở `/data/runs/{id}/checkpoint.json`.
- Worker khởi động lại sẽ tự chạy tiếp phiên đang chạy dở, tối đa 3 lần mỗi phiên. Phiên bạn bấm **Dừng** không tự chạy lại.
- Thời gian ước tính (`GET /api/estimate`) chỉ để tham khảo, giả định 40% host có DNS; sau bước kiểm tra được tính lại bằng số thật.

### Xóa phiên

Bấm **Xóa** trong **Phiên quét** hoặc ở trang kết quả (`DELETE /api/jobs/{id}`). Dữ liệu phiên, ảnh chụp và checkpoint bị xóa vĩnh viễn. Phiên đang chạy hoặc đang đợi phải **Dừng** trước.

### Telegram

1. Nhắn `/newbot` cho **@BotFather** để lấy token, đặt `TELEGRAM_BOT_TOKEN` trong `.env`, chạy `docker compose up -d`.
2. Gửi `/start` cho bot. Bot trả lời Chat ID; đặt `TELEGRAM_CHAT_ID` rồi chạy lại `docker compose up -d`.
3. Mở **Kết nối → Gửi tin thử**.

Bot báo khi phiên hoàn tất, một phần hoặc lỗi. Phiên theo lịch chỉ báo khi có host mới, đổi trạng thái/tiêu đề/công nghệ, có finding hoặc bị lỗi; chỉ đổi IP thì bỏ qua. Lệnh `/status`, `/sessions`, `/help` chỉ đọc và chỉ trả lời đúng Chat ID đã cấu hình. Mỗi bot chỉ dùng cho một bản ReconTool, và không đặt webhook cho bot.

Tin nhắn chứa tên miền và hostname, đi qua máy chủ Telegram và không mã hóa đầu cuối. Kiểm tra quy định bảo mật của chương trình riêng tư trước khi bật. Token không gửi về trình duyệt và không truyền cho công cụ quét.

## Công cụ tích hợp

| Công cụ | Phiên bản | Kết quả |
| --- | --- | --- |
| Subfinder | 2.6.8 | Subdomain từ nguồn passive |
| SecurityTrails | REST v1 | Subdomain; báo lỗi quota/key hoặc giới hạn dữ liệu |
| crt.sh | JSON | Tên trong chứng chỉ; có thể cũ hoặc nguồn bị timeout |
| dnsx | 1.2.1 | A/AAAA/CNAME; phát hiện dấu hiệu wildcard qua hostname ngẫu nhiên |
| httpx (ProjectDiscovery) | 1.6.10 | Title/status/technology/redirect/content metadata/hash/CDN |
| Chromium + Playwright | Playwright 1.51.0, Chromium từ Debian | PNG chụp giao diện, gallery có xác thực |
| gau | 2.2.4 | URL từ Wayback/Common Crawl, đánh dấu chưa xác minh |
| Katana | 1.1.2 | Crawl có giới hạn depth/time/rate và phân tích JavaScript |
| Nuclei | 3.3.10 | Hai profile template GET tuyển chọn: technology header; thêm directory listing |
| ffuf | 2.1.0 | Kiểm tra danh sách 14 đường dẫn; lưu URL và HTTP status |
| Shodan | REST API | Ports/CVE/last_update theo IP, cache theo IP trong từng lượt |

Không chạy toàn bộ kho nuclei-templates. Template của bản này nằm trong `app/templates`, revision `recon-curated-v1`; không có exploit, fuzzing template, OAST, code hoặc headless template. Findings luôn là `needs_verification`. Đây chưa phải scanner CVE tổng quát. ffuf dùng wordlist nhỏ trong `app/wordlists`, không nhận lệnh/flags/wordlist tùy ý từ trình duyệt. Screenshot dùng Chromium thay cho gowitness. Amass chạy passive trong phiên khám phá mới. Burp/Param Miner chạy riêng, hệ thống hỗ trợ xuất URL và nhập issues XML; chưa nhúng Burp hoặc Naabu.

## Scope và kiểm soát kết nối

- Scope theo **hostname**, không hỗ trợ giới hạn đường dẫn. Nhập `example.com` chỉ cho apex; `*.example.com` chỉ cho subdomain. Include và exclude nhận hostname, không nhận URL hoặc regex tùy ý. Exclude có ưu tiên cao hơn include.
- Các bước HTTP của công cụ đi qua proxy nội bộ theo scope và danh sách host đã chọn. Proxy phân giải lại DNS khi mở kết nối, chặn IP không public/mixed public-private và kết nối tới IP đã kiểm tra. Không tự theo redirect trong httpx/Katana/Nuclei/ffuf. Chromium chặn request ngoài scope, POST và WebSocket; service worker bị tắt.
- Proxy giữ nguyên TLS bằng CONNECT, **không giải mã TLS để lọc path hay đếm request bên trong tunnel**. Giới hạn request được cấu hình ở từng công cụ; screenshot được điều tiết ở request interception. Proxy không phải sandbox hệ điều hành cho binary tùy ý; chỉ chạy các binary/flags cố định.
- CNAME bên ngoài được lưu làm dữ liệu, không tự mở rộng phạm vi quét. IP public dùng chung không làm các hostname khác trở thành in scope. Native HTTP probe ghim IP và xác minh TLS. httpx có hành vi TLS của riêng công cụ; fingerprint không chứng minh chứng chỉ hợp lệ.
- Đổi scope chương trình sẽ yêu cầu dừng các phiên đang đợi/đang chạy. Phiên mới/lịch chạy sau dùng scope hiện tại. Scope đã dùng trong phiên được giữ trong báo cáo.
- Chỉ nhận header nhận diện một dòng, không nhận Host/Authorization/Cookie/proxy header. Bản này chưa hỗ trợ crawling với tài khoản đăng nhập.

Đọc brief trước khi thiết lập scope: [Bugcrowd](https://docs.bugcrowd.com/researchers/participating-in-program/reviewing-bounty-briefs/), [Intigriti](https://kb.intigriti.com/en/articles/5379096-in-scope-or-out-of-scope).

## Dữ liệu và báo cáo

XLSX, TXT, CSV, PDF, JSON được xuất theo tab đang chọn (Ảnh dùng dữ liệu tài sản). XLSX có các sheet tài sản, endpoint, findings, thay đổi và trạng thái bước nếu có dữ liệu. JSON ở tab Tài sản giữ toàn bộ phiên, các tab khác xuất dataset tương ứng. TXT/CSV/PDF xuất dataset của tab. Trường đầu vào có thể là công thức Excel được giữ thành text. PDF có font Unicode cho tiếng Việt.

Tài sản có nguồn, IP, title, CNAME, công nghệ/bằng chứng, trạng thái, thời điểm kiểm tra, first_seen/last_seen và dấu thay đổi. Endpoints lưu URL/method/parameters/source/status/verified; URL từ archive không tự xem là còn hoạt động. Ảnh PNG lưu riêng trong volume, không nhúng vào XLSX/PDF.

- `web_alive`: HTTP phản hồi, bao gồm 3xx/4xx/5xx, không đồng nghĩa ứng dụng khỏe mạnh.
- `dns_only`: có DNS nhưng native probe chưa nhận HTTP 80/443; httpx có thể bổ sung kết quả ở các cổng được cấu hình.
- `unresolved` khác với `dns_error` (lỗi/timeout).
- `blocked_private_ip`: chặn IP không public; `out_of_scope`: tài sản bị loại khỏi các bước chủ động.
- Dấu wildcard là gợi ý, có thể trùng do CDN; không tự xóa tài sản dựa trên cùng IP.
- `not_seen` trong diff chỉ có nghĩa không thấy trong phiên mới; không khẳng định tài sản bị gỡ. Chỉ so sánh với phiên `completed` cùng domain/chương trình trước đó.
- Fingerprint và CVE từ Shodan là đầu mối cần xác minh. Shodan trả dữ liệu theo IP, có thể cũ hoặc thuộc dịch vụ khác trên CDN/shared hosting.

Giới hạn: MAX_HOSTS mặc định 2000; tối đa 3000 endpoint/phiên; số URL/bước mặc định 100; screenshot tối đa 50 host; gau tối đa 30 host/lượt; ffuf tối đa 20 URL và 60 giây/URL, còn chịu timeout tổng của bước. Output mỗi tiến trình giới hạn 12 MiB; mỗi bước mặc định 180 giây. Kết quả có thể không đầy đủ do quota, timeout hoặc giới hạn. Native HTTP probe xử lý tuần tự để tôn trọng rate của scope.

## Docker và lưu trữ

Compose có ba service:

- `recon`: web/API, chỉ bind `127.0.0.1`, cổng `RECON_PORT` (mặc định 8000).
- `worker`: chạy pipeline và scheduler; SQLite queue lưu bền, chạy một worker.
- `browser`: Chromium tách riêng, không publish port, xác thực nội bộ bằng BROWSER_TOKEN.

Volume `recon-data` chứa SQLite và `runs/<job_id>/*.png`. Restart API không đánh dấu nhầm job của worker là interrupted. Worker restart giữ job đang đợi, đánh dấu job đang chạy là interrupted và giữ phần đã lưu. Không scale nhiều worker/replica với cấu hình SQLite này. Khi cần hàng đợi phân tán có thể chuyển sang Redis/Postgres sau.

Nếu triển khai ngoài localhost: cấu hình APP_TOKEN, đổi BROWSER_TOKEN và dùng reverse proxy HTTPS/kiểm soát truy cập hạ tầng. Không public cổng browser. Không commit `.env`.

## API

Swagger: `/docs`. API dùng `Authorization: Bearer <APP_TOKEN>` khi được cấu hình.

```http
POST /api/programs

{"name":"Example","platform":"Bugcrowd","include":["example.com","*.example.com"],"exclude":["payments.example.com"],"rate":2,"ports":[80,443],"headers":{"X-Bug-Bounty":"researcher"}}
```

```http
POST /api/jobs

{"domain":"example.com","program_id":"<id>","sources":["subfinder","crtsh"],"check_alive":true,"tools":["dnsx","httpx","screenshots","katana","gau"],"depth":2,"max_urls":100,"timeout":180}
```

Các endpoint khác: `GET /api/jobs`, `GET /api/jobs/{id}`, `POST /api/jobs/{id}/check` với `hosts:null` hoặc danh sách hostname, `tools` và `nuclei_profile`; `POST /api/jobs/{id}/cancel`; `GET /api/jobs/{id}/export/{fmt}?dataset=assets|endpoints|findings|changes`; `GET /api/jobs/{id}/screenshots/{name}`; `GET/POST /api/programs`; `PUT /api/programs/{id}`; `GET/POST /api/schedules`; `DELETE /api/schedules/{id}`.

## Build lỗi DNS/proxy

`No address associated with hostname` trước `No matching distribution found` là lỗi DNS/kết nối tới kho Python. Kiểm tra:

```powershell
docker run --rm python:3.12-slim python -c "import socket; print(socket.getaddrinfo('pypi.org',443)); print(socket.getaddrinfo('files.pythonhosted.org',443))"
```

Nếu lỗi, bổ sung DNS truy cập được vào JSON hiện có tại Docker Desktop → Settings → Docker Engine rồi Apply & Restart. Ví dụ mạng cho phép DNS công cộng: `"dns": ["1.1.1.1", "8.8.8.8"]`. Trong mạng công ty/VPN dùng DNS nội bộ phù hợp. Giữ các trường JSON khác. Restart ảnh hưởng container đang chạy. Linux dùng `/etc/docker/daemon.json`. `dns` ở cấp service trong Compose không sửa DNS của bước build.

Nếu cần proxy:

```powershell
docker compose build --build-arg HTTP_PROXY=http://proxy.company:8080 --build-arg HTTPS_PROXY=http://proxy.company:8080
docker compose up -d
```

Mirror Python: đặt `BUILD_PIP_INDEX_URL=https://mirror.company/simple` trong `.env`, không nhúng credentials vào build args. Retry/timeout không thay thế sửa DNS. Tài liệu: [Docker DNS](https://docs.docker.com/engine/daemon/troubleshoot/), [Docker proxy](https://docs.docker.com/engine/cli/proxy/).

## Kiểm thử và phát triển

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt httpx
.\.venv\Scripts\python -m pytest -q
node scripts/check_frontend.cjs
```

Browser smoke: cài Playwright vào môi trường phát triển và dùng Microsoft Edge, chạy `python scripts/browser_smoke.py`. Kiểm tra cấu hình/token với backend thật, sau đó dùng API fixture cho thao tác chương trình/scope, pipeline, tabs, báo cáo, theme và responsive; không quét mục tiêu bên ngoài. Ảnh kiểm chứng nằm trong `artifacts/`, không ghi token vào ảnh/log.

`scripts/tools_smoke.py` chạy trong image recon để kiểm chứng binary thật với web/DNS fixture cục bộ. Chỉ trong tiến trình test, resolver/pinning được thay thế để trỏ vào fixture; production không có tùy chọn bỏ chặn IP private. gau kiểm chứng parser/error handling qua mock vì provider là dịch vụ bên ngoài.

Chạy trực tiếp không có Docker: cài binary cần thiết vào PATH; `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000` dùng worker embedded. Scheduler cần Docker worker; screenshot cần BROWSER_URL hoặc Playwright/browser cục bộ.

Tài liệu công cụ: [Subfinder](https://github.com/projectdiscovery/subfinder), [dnsx](https://docs.projectdiscovery.io/opensource/dnsx/usage), [httpx](https://docs.projectdiscovery.io/opensource/httpx/usage), [Katana](https://github.com/projectdiscovery/katana), [gau](https://github.com/lc/gau), [Nuclei](https://docs.projectdiscovery.io/opensource/nuclei/running), [ffuf](https://github.com/ffuf/ffuf), [Shodan](https://developer.shodan.io/api).
