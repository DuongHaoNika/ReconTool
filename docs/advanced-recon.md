# Amass, puredns/dnsgen, Arjun và Param Miner

## Phiên khám phá mới

Trong tab Subdomain:

- Chọn **Amass** trong Nguồn dữ liệu để chạy passive enumeration. Adapter pin `amass 4.2.0`, chạy `enum -passive`; không bật brute force hoặc active mode của Amass. Resolver/QPS được truyền tường minh; upstream vẫn cần kiểm tra sức khỏe resolver bằng DNS TXT khi khởi tạo, ngay cả ở passive mode.
- Mở **Mở rộng DNS**, chọn **puredns** để thử danh sách hostname giới hạn từ seed và wordlist tích hợp; chọn **dnsgen** để thêm biến thể seed. dnsgen tự bật puredns vì các tên được sinh ra cần xác minh.
- Mặc định giới hạn 100 ứng viên; tối đa cấu hình 5000. Chỉ tên thuộc domain và include/exclude của chương trình được đưa vào puredns. dnsgen dùng tối đa 30 seed và fast mode. puredns chạy rate-limit public/trusted theo rate chương trình, một wildcard worker, hai wildcard tests. Timeout vẫn có thể kết thúc trước khi xử lý hết ngân sách.
- Resolver mặc định: 1.1.1.1 và 8.8.8.8 trong `app/wordlists/resolvers.txt`. Đây là resolver public quen thuộc, không phải danh sách resolver được tự kiểm định trong từng mạng.
- puredns pin 2.1.1 và massdns 1.1.0. Giữ lọc wildcard và xác minh trusted, không bỏ qua validation. Tên mới chỉ được thêm sau khi có kết quả resolve; nguồn và dấu thời gian được lưu. DNS resolve chưa chứng minh dịch vụ web hoạt động.

Các bước nằm trước DNS/HTTP của phiên. Sau đó chỉ hostname còn trong scope mới được probe HTTP. Giới hạn MAX_HOSTS tiếp tục áp dụng. Nếu timeout, hệ thống giữ output đã ghi được và báo stage failed/phiên partial.

Amass/DNS expansion chỉ chạy khi tạo phiên mới hoặc lặp lại khám phá; bấm Kiểm tra một/nhiều hostname không tự enumerate lại tên miền. Muốn discovery thụ động đơn thuần, bỏ Kiểm tra hoạt động và bỏ các bước web/TCP trong pipeline. puredns vẫn gửi truy vấn DNS nếu được chọn.

## Arjun

Trong Pipeline → Kiểm tra tùy chọn, chọn **Arjun**, rồi kiểm tra một hoặc nhiều hostname như bình thường. Arjun pin 2.2.7, chạy GET, một thread, delay/rate theo chương trình, wordlist 40 tên tham số tích hợp. Ưu tiên GET endpoint đã được quan sát hoặc kiểm tra HEAD và các URL web live; khử trùng theo origin/path; tối đa 3 URL/lượt. Bỏ qua những đường dẫn hành động như logout/delete.

Wrapper bắt buộc mọi request qua ScopeProxy, không theo redirect, không dùng proxy từ môi trường. Response giới hạn 256 KiB; ngân sách 80 request/URL, gồm request baseline/xác minh. Timeout và hủy tiến trình dừng cả nhóm tiến trình con trên Linux, gồm massdns. Nếu hết ngân sách hoặc lỗi, kết quả được đánh dấu partial/skipped khi có dữ liệu, không được diễn giải thành không có tham số ẩn.

Mở kết quả subdomain → **Tham số ẩn · Arjun / Param Miner** để xem URL, tên tham số, trạng thái, thời gian và ngân sách. Dữ liệu được export trong trường `hidden_parameters`. Không lưu headers từ JSON output của Arjun vào báo cáo asset. Các file chạy tạm nằm trong Docker data volume; header nhận diện chương trình được chuyển cho tool khi chạy.

Phát hiện khác biệt response là tín hiệu tham số có thể có tác dụng, không phải chứng minh lỗ hổng. Chưa hỗ trợ POST/JSON/XML fuzzing, cookie/header mining tự động hoặc wordlist tùy ý.

## Param Miner và Burp

[Param Miner](https://github.com/PortSwigger/param-miner) là extension của Burp Suite, không có CLI độc lập được adapter này chạy trong Docker. Theo hướng dẫn upstream, cài qua BApps và chạy Guess params/headers/cookies trên request trong Burp. Burp Pro nhận kết quả dưới dạng scanner issues; Community hiển thị kết quả trong extension Output.

Luồng đã tích hợp:

1. Mở kết quả một subdomain, bấm **URL cho Burp** để tải danh sách GET URL thuộc hostname và scope hiện tại. Đây là danh sách URL, không phải Burp project hoặc raw HTTP request; dùng để lựa chọn target trong Burp.
2. Cài Param Miner từ BApps, tự cấu hình scope/rate trong Burp rồi chạy trên các request cần nghiên cứu.
3. Xuất scanner issues dạng **XML** từ Burp và bấm **Nhập Burp XML** trong kết quả subdomain. Luồng XML phù hợp với bản Burp có chức năng xuất scanner issues; bản Community Output chưa có importer riêng.
4. Backend đối chiếu scope mới nhất, chỉ nhận issue thuộc hostname đang xem; khử trùng theo tên và URL. Findings được gắn nguồn `burp` và trạng thái `needs_verification`. Với tên issue dạng `Secret input: name`, `Hidden parameter: name`, `Unkeyed input: name`, tên tham số được thêm vào phần Tham số ẩn dưới nhãn nhập từ Burp.

Importer tối đa 2 MiB, 1000 issue, UTF-8 XML. Hỗ trợ ELEMENT DTD nội bộ của Burp, từ chối entity/external DTD. Không lưu raw request, response hoặc issueDetail, không gửi request đến target khi import. Findings Burp khác cũng có thể được nhập nhưng không được gọi là kết quả do hệ thống tự chạy Param Miner.

API có auth như những route khác:

```text
GET  /api/jobs/{job_id}/burp/targets?host=api.example.com
POST /api/jobs/{job_id}/burp/import?host=api.example.com
Content-Type: application/xml
```

## Giao diện

Phông **JetBrains Mono**, Light (nhấn mạnh dùng Medium), phục vụ từ `/static/fonts/`, có giấy phép OFL đi kèm. Không gọi Google Fonts/CDN lúc dùng ứng dụng. Màu indigo/slate, thẻ và điều hướng mới dùng chung Sáng/Tối; bảng URL giữ tỷ lệ 50% đã yêu cầu. Màn hình nhỏ vẫn cuộn bảng ngang bên trong khung.

## Tham khảo upstream và phiên bản

- [Amass v4.2.0](https://github.com/owasp-amass/amass/tree/v4.2.0): pin dòng CLI đã kiểm thử, không tuyên bố là bản mới nhất.
- [puredns v2.1.1](https://github.com/d3mondev/puredns/tree/v2.1.1), [massdns v1.1.0](https://github.com/blechschmidt/massdns/tree/v1.1.0). Build massdns thêm cast `sockaddr` cho lời gọi bind để tương thích GCC mới; không tắt cảnh báo kiểu dữ liệu toàn bộ project.
- [dnsgen trên PyPI](https://pypi.org/project/dnsgen/1.0.4/): pin gói phát hành 1.0.4; số phiên bản trên nhánh GitHub mới hơn không nhất thiết đã phát hành lên PyPI.
- [Arjun 2.2.7](https://github.com/s0md3v/Arjun/tree/2.2.7).
- [Param Miner](https://github.com/PortSwigger/param-miner): extension do Burp quản lý; hệ thống hỗ trợ trao đổi kết quả.
