# pypi-patch-presence

**Bản vá có thật trong gói không?** Công cụ và bộ dữ liệu kiểm chứng phạm vi phiên bản (“bị ảnh hưởng từ … đến
trước …”) của các cảnh báo lỗ hổng PyPI ngay trên **tệp phát hành thật** trên PyPI, thay vì tin vào thẻ git hay
lời khai của cảnh báo.

Mọi công cụ quét phụ thuộc (pip-audit, osv-scanner, Dependabot, …) quyết định “phiên bản này có lỗ hổng không” chỉ
bằng phạm vi phiên bản ghi trong cơ sở dữ liệu cảnh báo. Nếu mốc “đã vá” đặt sớm hơn bản thật sự có bản vá, người
dùng được báo an toàn trong khi vẫn chạy mã có lỗi; nếu đặt muộn hơn, hoặc bỏ qua bản vá ngược (backport) trên nhánh
cũ, người dùng bị báo động thừa. Kho này đo hai cơ sở dữ liệu lớn nhất cho PyPI, PyPA Advisory Database và GitHub
Advisory Database, trên chính các wheel/sdist đã phát hành.

## Kết quả chính

<!-- results:begin -->
- 8.470 đơn vị (lỗ hổng × gói) từ PyPA và GitHub Advisory Database; 3.655 đơn vị đo được trên 67.405 cặp (đơn vị, phiên bản) của tệp phát hành thật trên PyPI.
- Khớp với tệp phát hành: PyPA 2.029/2.736 đơn vị, GitHub 2.504/3.199.
- Mốc ‘đã vá’ đặt sớm hơn bản có bản vá (bỏ sót): PyPA 72, GitHub 32 đơn vị; nhánh cũ không được liệt kê: PyPA 154, GitHub 159.
- Bản vá có sớm hơn mốc ‘đã vá’ (báo thừa): PyPA 131, GitHub 115 đơn vị.
- Kiểm tra thủ công mù 44 ca: nhãn đúng 44/44; sai lệch có thật ở 18/20 ca bỏ sót nhưng chỉ 5/10 ca báo thừa (commit được tham chiếu không phải bản vá).
<!-- results:end -->

Bảng và hình đầy đủ: [docs/RESULTS.md](docs/RESULTS.md). Các ví dụ đã kiểm tay và giới hạn của phương pháp:
[docs/FINDINGS.md](docs/FINDINGS.md). Phương pháp: [docs/METHOD.md](docs/METHOD.md). Đề cương nghiên cứu và các
công trình liên quan: [docs/de-cuong-nghien-cuu.md](docs/de-cuong-nghien-cuu.md).

## Cách làm, tóm tắt

1. **Đơn vị**: gộp bản ghi PyPA (PYSEC) và GitHub (GHSA) theo bí danh (PYSEC/GHSA/CVE) thành “một lỗ hổng trong
   một gói”; mỗi nguồn giữ nguyên lời khai của mình: phạm vi `ECOSYSTEM` của PyPA, danh sách phiên bản PyPA liệt kê,
   phạm vi của GitHub. Phạm vi được đọc đúng quy tắc của lược đồ OSV với thứ tự phiên bản PEP 440.
2. **Chữ ký bản vá**: với mỗi commit vá được cảnh báo tham chiếu, lấy các cặp dòng liên tiếp (đã chuẩn hoá khoảng
   trắng) mà commit thêm vào và gỡ ra trong các tệp thật sự được phát hành (bỏ test, tài liệu, changelog, …), băm
   bằng BLAKE2b.
3. **Đo tệp phát hành**: đọc đúng các tệp cần thiết trong wheel bằng HTTP range (không tải cả gói), quanh mỗi mốc
   được khai (±6 bản, nới rộng khi nhãn cho thấy mốc thật nằm ngoài cửa sổ). Mỗi bản phát hành được gán nhãn
   *đã vá*, *còn lỗ hổng*, *một phần*, *không có tệp* hoặc *không rõ* theo tỉ lệ cặp dòng tìm thấy.
4. **Đối chiếu**: so nhãn với lời khai của từng nguồn, phân loại sai lệch (bỏ sót: mốc “đã vá” quá sớm, nhánh cũ
   không được liệt kê, mốc “bắt đầu” quá muộn; báo thừa: bản vá có sớm hơn, phạm vi quá rộng; bản tiền phát hành
   được tách riêng) và chỉ tính một sai lệch khi ngày tải lên hoặc các bản sau cùng nhánh xác nhận nó.
5. **Kiểm chứng**: 44 trường hợp lấy mẫu phân tầng được đọc mã mù (không biết nhãn); `spot-check` tải lại một mẫu
   commit và tệp phát hành từ mạng để kiểm các số đo đã đóng băng.

## Tái lập

```bash
make install       # Python ≥ 3.11
make test lint
make reproduce     # dựng lại mọi bảng, số và hình từ results/raw, không cần mạng
make spot-check    # tải lại một mẫu commit (GitHub) và tệp phát hành (PyPI), so với số đo đã đóng băng
make all           # chạy lại toàn bộ từ đầu: ~10 phút cho commit, ~30 phút và ~21 GB đọc từng phần cho PyPI
```

`results/raw` là đầu ra đóng băng của các bước cần mạng (đơn vị, chữ ký, số đo, ghi chú; gzip tất định).
`compare` và `report` chỉ đọc các tệp này, và CI kiểm rằng chạy lại cho đúng các tệp kết quả đã commit, rằng
`collect` trên hai cơ sở dữ liệu ở commit đã ghim cho đúng các đơn vị đã đóng băng, và chạy `spot-check`.

## Cấu trúc kho

```
src/patchpresence/   osv.py (đọc phạm vi OSV), advisories.py (gộp đơn vị), signature.py, commits.py,
                     pypi.py (đọc wheel/sdist bằng HTTP range), presence.py (nhãn), pipeline.py,
                     compare.py (phân loại, xác nhận), review.py (mẫu kiểm tay mù), spotcheck.py, report/
data/                sources.lock (commit đã ghim), sources.json, excluded-units.sha256
results/             summary.json, units.csv, versions.csv, corrections.json, manual_review.csv, raw/
docs/                RESULTS.md (sinh tự động), METHOD.md, FINDINGS.md, de-cuong-nghien-cuu.md, figures/
```

## Giới hạn

- Phương pháp coi mọi commit được cảnh báo tham chiếu là bản vá. Kiểm tay cho thấy đây là nguồn lỗi chính của
  loại “báo thừa”: commit gây lỗi, bản vá trước chưa đầy đủ hay commit không liên quan cũng được tham chiếu. Danh
  sách báo thừa vì vậy là danh sách cần người xem lại.
- Chỉ đo được lỗ hổng có commit vá trên GitHub làm thay đổi tệp Python (hoặc tệp được phát hành khác) có trong gói;
  bản vá trong mã C được biên dịch, hay chỉ có trong tài liệu, nằm ngoài tầm.
- Có mã của bản vá chưa chắc là hết lỗ hổng, và thiếu mã của bản vá chưa chắc là có lỗ hổng (tính năng có lỗi có
  thể chưa tồn tại). Đây là phép đo sự có mặt của bản vá, không phải phép thử khai thác.
- 15 đơn vị bị loại khỏi dữ liệu công bố (xem `NOTICE`).

## Trích dẫn và giấy phép

Mã nguồn: MIT. Dữ liệu dẫn xuất từ hai cơ sở dữ liệu cảnh báo: CC BY 4.0 (xem `NOTICE`). Cách trích dẫn:
`CITATION.cff`.
