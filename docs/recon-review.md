# Đánh giá recon cho bug bounty

Bản hiện tại phù hợp làm nền tảng recon web cho target có scope hostname rõ ràng: tìm subdomain, kiểm tra DNS/HTTP, nhận diện công nghệ, screenshot, URL lịch sử/crawl, content discovery và theo dõi thay đổi. Chưa thể thay thế kiểm thử thủ công về phân quyền, phiên đăng nhập và business logic. Số lượng subdomain hoặc điểm ưu tiên không đo số lỗ hổng.

## Đã triển khai trong bản nâng cấp

| Khoảng trống | Thực hiện | Nơi xem |
| --- | --- | --- |
| URL gau cũ chưa biết còn phản hồi | `verify`: HEAD, lưu thời gian, HTTP, content type và Location; không theo redirect, không fallback GET | Endpoints → dòng HEAD dưới URL |
| Thiếu đầu vào từ JavaScript/form | `javascript`: GET trang live và script được tham chiếu, phân tích chuỗi URL, action/method và tên input | Endpoints, nguồn javascript/form và evidence_url |
| Chưa quan sát TCP trên cổng web khác | `ports`: TCP connect tới một IP public đã kiểm tra, chỉ các cổng khai báo trong chương trình | Kết quả subdomain → Cổng TCP |
| Nhiều URL trùng cấu trúc, khó chọn target | `triage`: nhóm route theo method, query key và ID số/UUID, thống kê tên tham số và tín hiệu API/auth/admin/upload/docs | Kết quả subdomain → Ưu tiên nghiên cứu |
| Cần đánh giá lại dữ liệu cũ mà không quét | Nút **Phân tích dữ liệu đã lưu**, API `POST /api/jobs/{id}/research` với `hosts` | Kết quả riêng subdomain |
| Kiểm tra lại một host làm mất findings host khác | Chỉ thay findings Nuclei thuộc các hostname được chọn | Findings và export |
| ffuf gặp wildcard/soft 404 | Bật auto-calibration `-ac`; đây là bộ lọc heuristic, vẫn cần xem lại | Bước ffuf |
| Giới hạn kiểm tra lại chưa theo UI | API check nhận depth/max_urls/timeout từ giao diện | Cấu hình pipeline của phiên/subdomain |

Bốn bước trên là module Python tích hợp, phiên bản `native-v1`, không phải binary Naabu/Arjun/LinkFinder. Bản tiếp theo đã thêm các binary Amass/puredns/massdns và gói dnsgen/Arjun được pin trong Dockerfile/requirements-tools.txt, xem [hướng dẫn nâng cấp](advanced-recon.md). Container tiếp tục chạy không có quyền raw socket.

## Cách dùng

1. Chọn chương trình, cập nhật include/exclude, header nhận diện, rate và các cổng HTTP được phép (ví dụ 80,443,8080,8443 nếu chương trình cho phép). Không suy rộng phạm vi IP/CDN từ hostname.
2. Preset **Nhanh** chọn dnsx/httpx/triage. **Web mở rộng** thêm gau/Katana/JS/Forms/URL HEAD. TCP, Screenshot, Nuclei và ffuf lựa chọn riêng.
3. Bấm kiểm tra một dòng, nhiều dòng hoặc toàn bộ. Các bước mới chỉ xử lý hostname được chọn; proxy vẫn giới hạn hostname/cổng, kiểm tra DNS public và không theo redirect cho các request native.
4. Mở **Xem kết quả** của hostname. Dùng **Phân tích dữ liệu đã lưu** với phiên cũ để có nhóm route/tham số ngay mà không gửi request tới target.
5. Export riêng host hoặc toàn phiên. Báo cáo asset có `research` và `port_scan` trong JSON/XLSX/TXT/CSV/PDF; dataset endpoint giữ `tags`, `route_group`, `evidence_url`, `verification` khi đã thu thập.

Thứ tự: kiểm tra DNS/HTTP cơ bản → dnsx → TCP → httpx → gau → Katana → JS/Forms → Screenshot → Nuclei → ffuf → URL HEAD → triage → so sánh phiên. Chỉ chạy những bước đã chọn.

Ngân sách: max_urls giới hạn URL mỗi bước; JS tối đa 50 lần tải và 256 KiB/body, không tải source map; TCP tối đa 100 hostname và 10 cổng đã cấu hình, một IP/hostname; timeout áp dụng mỗi bước, không phải toàn pipeline. Với nhiều host, nên chia nhỏ lượt kiểm tra. Stage có hosts, count và details khi thích hợp. Đạt giới hạn không có nghĩa đã phủ hết target.

HEAD không xác nhận hành vi GET: 405/501 được ghi `method_not_supported`; 401/403/404 vẫn là phản hồi HTTP. POST form chỉ là cấu trúc quan sát, không được submit. URL trích xuất tĩnh có thể không đúng hoặc thiếu giá trị động; tên input không phải tham số ẩn đã được xác minh. Các bước không thử payload khai thác.

Điểm ưu tiên cộng theo sự hiện diện của nhóm tín hiệu: API 15, auth 15, admin 15, upload 20, docs 10, tham số 10; cao từ 50, vừa từ 20. Đây là heuristic v1, không phải CVSS hoặc xác suất có bug. Có thể bỏ sót ứng dụng thú vị không khớp các tên đường dẫn này. UI hiện tối đa 200 nhóm route/100 tên tham số; số URL trong báo cáo vẫn là tổng endpoint của host. Phân tích offline dùng dữ liệu quan sát đã lưu, không đảm bảo scope vẫn còn hiệu lực.

## Những phần vẫn nên mở rộng

| Nhu cầu | Công cụ tham khảo | Trạng thái/điều kiện tích hợp tiếp |
| --- | --- | --- |
| Asset mapping sâu, quan hệ DNS/ASN | [OWASP Amass](https://github.com/owasp-amass/amass) | Đã có passive enumeration theo tên miền; chưa mở rộng ASN/organization ownership. |
| DNS brute force/permutation lớn | [puredns](https://github.com/d3mondev/puredns), [dnsgen](https://github.com/ProjectAnte/dnsgen) | Đã tích hợp có ngân sách ứng viên, lọc scope, wildcard/trusted validation; chưa có resolver pool lớn hoặc wordlist tùy ý. |
| Scan nhiều cổng và service fingerprint | [Naabu](https://github.com/projectdiscovery/naabu), [Nmap](https://nmap.org/book/man-version-detection.html) | Chưa cài binary. TCP tích hợp chỉ kiểm tra reachability, không đoán dịch vụ hoặc quét toàn dải cổng. |
| Tham số ẩn/header/cookie | [Arjun](https://github.com/s0md3v/Arjun), [Param Miner](https://github.com/PortSwigger/param-miner) | Đã tích hợp Arjun GET có request budget; Param Miner qua xuất URL/nhập Burp issues XML. Chưa có Burp headless hoặc tự động fuzz header/cookie. |
| Recon đăng nhập, phân quyền, business logic | [Burp Suite](https://portswigger.net/burp/documentation/desktop) | Workflow thủ công riêng. Hệ thống hiện không lưu cookie/token ứng dụng đích hoặc chạy kiểm tra nhiều tài khoản. |
| Phân tích API schema, source map, secret | OpenAPI parser, [Gitleaks](https://github.com/gitleaks/gitleaks) | Chưa tích hợp parser/secret scan. JS hiện thu thập URL và input, không xác minh credential hoặc tải cả repository. |
| Takeover, cloud storage exposure | DNS/service ownership validation, template review | Chưa triển khai kết luận takeover hoặc tự nhận tài nguyên. CNAME và Shodan chỉ là manh mối. |
| Scope theo đường dẫn, đồng bộ nền tảng | Scope import/diff và request enforcement | Hiện nhập tay theo hostname/cổng; chưa sync Bugcrowd/Intigriti, chưa hỗ trợ giới hạn theo path. HTTPS của binary qua CONNECT không cho proxy hiện tại kiểm tra path. |

[Katana](https://github.com/projectdiscovery/katana) đã có JS crawling trong pipeline (`-jc`); module mới bổ sung nguồn bằng chứng/form và dữ liệu phục vụ triage. [ffuf](https://github.com/ffuf/ffuf) hỗ trợ auto-calibration, nhưng không loại bỏ hoàn toàn soft 404. Shodan CVE vẫn là dữ liệu cấp IP, không phải lỗ hổng đã xác minh của hostname.

## Kiểm chứng

`tests/test_research.py` kiểm tra scope/filter URL, parsing form, nhóm route, bảo toàn dữ liệu host khác, HEAD không follow redirect/không POST, IP pinning/cổng, API offline và export. HTTP fixture chạy local với resolver mock; không gửi quét tới target bên ngoài. Browser smoke kiểm tra preset và phân tích offline từng host bằng API giả lập.
