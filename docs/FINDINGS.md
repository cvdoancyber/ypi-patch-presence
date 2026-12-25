# Phát hiện đã kiểm tay và giới hạn

Các ví dụ dưới đây đều đã được đọc lại trên mã của tệp phát hành và commit vá. Ca có mã `Cxx` thuộc mẫu kiểm tay mù
(`results/manual_review.csv`); các ví dụ khác được kiểm trong lúc phát triển phương pháp. Số liệu tổng hợp ở
[RESULTS.md](RESULTS.md).

## 1. Mốc “đã vá” của PyPA thường sớm hơn một bản

Ở 72 đơn vị, lời khai của PyPA gọi một bản là đã vá trong khi tệp phát hành chưa có bản vá (`missed_fixed`); ở 35 đơn
vị trong số đó, phạm vi của GitHub lại khớp với tệp. Với GitHub con số là 32. Phần lớn chỉ lệch một bản (30/44 đơn vị
của PyPA có độ lệch đo được), đúng kiểu lỗi “ghi số phiên bản của bản phát hành *trước* bản vá”.

| Ca | Gói, phiên bản | PyPA nói | GitHub nói | Tệp phát hành |
|---|---|---|---|---|
| C10, C42 | ansible 2.9.6 | đã vá từ 2.9.6 | đã vá từ 2.9.7 | mã cũ (mkdtemp, vault) còn nguyên |
| C14 | ansible 2.8.5 | ảnh hưởng đến trước 2.8.1 | đến trước 2.8.6 | `_handle_no_log_values` cũ còn nguyên |
| C19 | keras 3.8.0 | đã vá từ 3.8.0 | từ 3.9.0 | chưa có kiểm tra `isinstance(layer, Operation)` |
| C24 | numpy 1.16.2 | đã vá từ 1.16.1 | từ 1.16.3 | `allow_pickle` vẫn mặc định `True` |
| C15 | flask-appbuilder 3.4.3 | từ 3.4.2 | từ 3.4.4 | 9/9 cặp dòng cũ còn, 0/14 cặp mới |
| C44 | archivy 1.7.0 | từ 1.7.0 | từ 1.7.1 | chuyển hướng `next` chưa kiểm |
| — | Pillow 8.1.1 (CVE-2021-27921/27922/27923) | từ 8.1.1 | từ 8.1.2 | bản vá chỉ có từ 8.1.2 |

Có khi cả hai cùng sai: mindsdb 23.2.4.0 (C07) vẫn gọi `extractall` không kiểm tra dù cả hai nói đã vá từ 23.2.1.0;
streamlit 1.53.1 (C28) vẫn bỏ bảng màu khỏi giá trị băm dù cả hai nói đã vá từ 1.53.1; ms-swift 4.2.3 (C30) vẫn băm ảnh
không kèm chế độ và kích thước dù cả hai nói bản cuối bị ảnh hưởng là 4.2.0.

## 2. Nhánh cũ bị bỏ ra ngoài

`missed_line` (154 đơn vị ở PyPA, 159 ở GitHub) là các nhánh phát hành không có mốc nào trong lời khai, có bản ra trước
bản vá và còn mã có lỗi. Django chiếm 67 (PyPA) và 70 (GitHub) đơn vị: phạm vi chỉ liệt kê các nhánh còn được hỗ trợ
lúc công bố, nên các nhánh đã hết hỗ trợ bị coi là an toàn. Ví dụ: django 1.6.11 (C34) vẫn gọi `self.create()` trong
`flush()`; với CVE-2018-6188, PyPA bỏ sót 1.11.8–1.11.9; murano 2.0.0 (C09) vẫn dùng `yaml.Constructor` trong khi chỉ
nhánh 1.0 có mốc. Với người dùng, đây là bỏ sót thật: công cụ quét báo an toàn cho một phiên bản còn lỗi.

## 3. Mốc “bắt đầu” và các lần “tái xuất hiện”

- rdiffweb 2.4.0 (C33): cookie phiên không có thuộc tính `Secure`; GitHub nói lỗi bắt đầu từ 2.4.1, PyPA nói từ đầu
  (PyPA đúng).
- jupyter-server-proxy 4.1.1 (C38): thông báo lỗi vẫn chèn `host` không thoát ký tự; PyPA cho lỗi “tái xuất hiện” từ
  4.1.2, GitHub từ 4.0.0 (GitHub đúng).
- django-cms 5.0.7 (C25): tiêu đề ngoại lệ chưa thoát ký tự đã có từ 5.0.7, trong khi cả hai nói lỗi bắt đầu từ 5.0.8.
- Django CVE-2018-6188 là lỗi hồi quy: 2.0a1 và 2.0b1 chưa bị, lỗi xuất hiện ở 2.0rc1. Phạm vi của GitHub tính cả các
  bản alpha/beta (`alarm_start`).

## 4. Bản vá ngược trên nhánh cũ không được ghi nhận

Ba ca trong mẫu: bản phát hành của nhánh cũ đã có bản vá, được tải lên sau ngày commit vá, nhưng phạm vi chỉ có một
mốc “đã vá” ở nhánh mới nhất nên mọi bản cũ hơn đều bị báo là có lỗi.

| Ca | Gói, phiên bản | Tải lên | Commit vá | Lời khai |
|---|---|---|---|---|
| C27 | distributed 2025.9.2 | 2026-01-26 | 2026-01-16 | ảnh hưởng đến trước 2026.1.0 |
| C32 | keras 3.12.3 | 2026-06-26 | 2026-06-02 | đến trước 3.15.0 |
| C21 | kolla 14.5.0 | 2022-09-09 | 2022-09-06 (Fix CVE-2022-38060) | đến trước 15.0.0.0rc1 |

Tương tự, beaker 1.6.4 (C08) đã có bản vá AES-CTR (PyPA nói đã vá từ 1.6.5.post1, GitHub từ 1.6.4: GitHub đúng), và
ubi-reader 0.8.2 (C17, tải lên 2022-07-05) đã có `is_safe_path` từ commit tháng 6/2022 trong khi cả hai nói đã vá từ
0.8.5 (giả định bản vá năm 2022 là đầy đủ).

## 5. Bản tiền phát hành

Khoảng 140–170 đơn vị mỗi nguồn có sai lệch chỉ ở bản tiền phát hành (rc, beta, dev). Lời khai thường không nói gì
về các bản này (PEP 440 xếp `2.0rc1` trước `2.0`), còn dự án như Airflow phát hành nhiều RC trước bản vá. Các loại
này được tách riêng để không làm nhiễu các loại chính.

## 6. Khi công cụ sai: giới hạn của phương pháp

Kiểm tay cho thấy nhãn đúng ở cả 44 ca, nhưng chỉ 5/10 báo thừa là sai lệch có thật. Mọi báo thừa sai đều có cùng một
gốc: commit mà cảnh báo tham chiếu không phải là bản vá đầy đủ của chính cảnh báo đó.

- **Commit gây lỗi**: apache-airflow 2.8.2 (C35) — commit #37310 “Fix permissions of parent folders …” thêm hàm đổi
  quyền các thư mục cha và có mặt từ 2.8.2, đúng bản mà cảnh báo nói lỗi bắt đầu, nên nhiều khả năng đây là commit
  gây lỗi chứ không phải bản vá; braintrust 0.2.0 (C03) — commit “added litellm wrapper” thêm tính năng, còn commit
  “fix(litellm): …” (2026-07-16) không có trong 0.2.0.
- **Commit không phải bản vá**: apache-libcloud 0.4.0 (C20) — commit chỉ thêm một chú thích cảnh báo, chứng chỉ vẫn
  không được kiểm; mốc 0.4.0 của GitHub cũng dựa trên commit này. typed-ast 1.3.0 (C23) — nhãn dựa trên commit “Fully
  incorporate the code from Python 3.7.2”; bản vá thật nằm trong mã C, không có trong wheel dưới dạng nguồn.
- **Bản vá trước, chưa đầy đủ**: praisonai 4.5.119 (C39) — commit là lần tăng cường kiểm tra lệnh MCP trước đó, còn
  cảnh báo nói về chính sự chưa đầy đủ của nó. Trước mẫu kiểm tay, cùng kiểu lỗi đã gặp ở jinja2 CVE-2014-0012 và
  Pillow CVE-2022-22817.
- **Commit trộn tái cấu trúc**: urllib3 CVE-2020-7212 — commit vừa vá vừa sửa mã không liên quan.
- **Tính năng chưa tồn tại**: filelock 3.20.3 (C37) — mô-đun ReadWriteLock có lỗi chưa có trong bản này, nên thiếu
  bản vá không có nghĩa là có lỗi.
- **Back-port khác nhánh**: Django CVE-2015-2241, nhánh 1.8 — chữ ký lấy từ commit back-port của nhánh 1.7, nên được
  để ở “chưa xác nhận”. Django CVE-2013-1443 — bản vá của 1.4.8 bị gỡ ở 1.4.9 để thay bằng cách vá khác; quy tắc “bản
  vá bị gỡ sau đó” (METHOD, mục 4) xử lý trường hợp này.
- **Lỗi của chính công cụ**: scrapy (C31) — bản ghi PyPA có `fixed: 2.0.0` và `introduced: 2.0.0` trong cùng một phạm
  vi; công cụ đã đọc theo một thứ tự tuỳ ý. Phạm vi như vậy nay bị coi là không đọc được.

Hệ quả thực tế: các bỏ sót (mốc “đã vá” quá sớm, nhánh cũ bị bỏ) đáng tin (18/20 ca đúng); các báo thừa là ứng viên
cần người xem lại, và việc đầu tiên khi xem lại là kiểm xem commit được tham chiếu có thật là bản vá hay không.
