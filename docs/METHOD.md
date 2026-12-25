# Phương pháp

Tài liệu này mô tả đúng những gì mã trong `src/patchpresence` làm; mọi ngưỡng đều nằm trong mã và được nêu ở đây.

## 1. Dữ liệu và đơn vị

- **Nguồn**: PyPA Advisory Database (7.948 bản ghi) và thư mục `advisories/github-reviewed` của GitHub Advisory
  Database (38.877 cảnh báo, 7.114 cảnh báo có gói PyPI), cả hai ở commit ghim trong `data/sources.lock`
  (ngày 2026-12-25). `scripts/fetch_data.sh` lấy đúng hai commit đó.
- **Đơn vị** = một lỗ hổng trong một gói. Các bản ghi được nối bằng union-find theo bí danh PYSEC, GHSA và CVE;
  tên gói được chuẩn hoá theo PEP 503. Mã đơn vị là `"<gói>:<mã nhỏ nhất>"`. Bản ghi đã rút lại (547) và bản ghi về
  gói độc hại (45) bị bỏ qua. Kết quả: 8.485 đơn vị; 15 đơn vị bị loại khỏi dữ liệu công bố (mục 9), còn 8.470.
- **Lời khai** của mỗi đơn vị, giữ riêng theo nguồn:
  - `pypa_range`: các phạm vi `ECOSYSTEM` của PyPA;
  - `pypa_versions`: danh sách phiên bản tường minh mà bản ghi PyPA liệt kê (OSV sinh ra từ thẻ git);
  - `ghsa_range`: các phạm vi `ECOSYSTEM` của GitHub.
- **Đọc phạm vi** (`osv.py`): theo quy tắc của lược đồ OSV. Trong một phạm vi, các sự kiện được sắp theo phiên bản
  (PEP 440); `introduced` bật trạng thái bị ảnh hưởng, `fixed` tắt tại phiên bản đó, `last_affected` tắt ngay sau
  phiên bản đó, `limit` chặn trên. `introduced: "0"` đứng trước mọi phiên bản. Một phạm vi có `introduced` và `fixed`
  (hoặc `last_affected`) **cùng một phiên bản** bị coi là không đọc được, vì lược đồ không quy định thứ tự và kết quả
  của mọi phiên bản sau phụ thuộc vào thứ tự đó (quy tắc này được thêm sau khi kiểm tay phát hiện một trường hợp;
  chỉ một đơn vị bị ảnh hưởng).
- **Commit vá**: hash ở sự kiện `fixed` của phạm vi `GIT` và các liên kết commit GitHub trong `references`. Hash ngắn
  được tính vào. 5.597 đơn vị có ít nhất một commit; 5.680 commit trong 1.154 kho.

## 2. Chữ ký bản vá (`signature.py`, `commits.py`)

- Commit được lấy bằng `git fetch --depth 2 --filter=blob:none origin <sha>` vào kho trần dạng partial clone; chỉ
  nội dung của các tệp bị đổi được lấy. Commit chưa lấy về không bao giờ được tra trước (trong partial clone, việc
  tra đó khiến git tự kéo cả lịch sử).
- Chỉ xét **tệp được phát hành**: bỏ test, tài liệu, changelog, `setup.py`, ví dụ, CI, … (danh sách trong
  `signature.shipped`). Bỏ commit đổi quá 400 tệp hoặc tệp lớn hơn 2 MB.
- Mỗi dòng được chuẩn hoá khoảng trắng; dòng trống bị bỏ. Đơn vị so khớp là **cặp hai dòng liên tiếp không trống**,
  băm BLAKE2b 8 byte. Một cặp chỉ được dùng nếu ít nhất một dòng “đủ thông tin” (≥ 8 ký tự và ≥ 5 ký tự chữ số).
  - `add`: cặp có trong tệp sau commit mà không có trong tệp trước;
  - `rem`: cặp có trong tệp trước mà không có trong tệp sau;
  - `ctx`: dòng không đổi trong hunk, xuất hiện đúng một lần ở cả hai phía (dùng làm neo, băm từng dòng).
  Hiệu tập hợp (không phải đa tập) bảo đảm một dòng đã có ở chỗ khác trong tệp không bị tính là “thêm vào”.

## 3. Tệp phát hành (`pypi.py`)

- Danh sách phiên bản và tệp từ PyPI JSON API. Mỗi phiên bản một tệp: wheel thuần Python nếu có, nếu không thì
  wheel khác, nếu không thì sdist.
- Wheel (zip) được đọc bằng HTTP range theo khối 64 KiB: đọc mục lục ở cuối tệp rồi chỉ các thành viên cần thiết.
  sdist dạng tar được đọc tuần tự cho đến khi đủ các thành viên cần tìm (tối đa 60 MB).
- Đường dẫn trong kho được ghép với thành viên trong gói theo **hậu tố dài nhất duy nhất**
  (`src/pkg/a.py` ↔ `pkg/a.py`).

## 4. Nhãn của một bản phát hành (`presence.py`)

Với mỗi commit, đếm trên các tệp ghép được: `A` = tỉ lệ cặp `add` có trong tệp phát hành, `R` = tỉ lệ cặp `rem`
còn trong tệp, `C` = tỉ lệ dòng `ctx` có mặt.

- **đã vá**: `A ≥ 0,75`, `R ≤ 0,25`, ít nhất 2 phần tử cùng chiều, và không cặp `rem` nào còn lại trừ khi có ít nhất 3
  cặp `add` khớp;
- **còn lỗ hổng**: đối xứng (`R ≥ 0,75`, `A ≤ 0,25`, …);
- commit chỉ thêm hoặc chỉ gỡ dùng thêm điều kiện `C ≥ 0,5`, để tệp không liên quan không bị gán nhãn;
- **không có tệp**: không thành viên nào ghép được; **không rõ**: còn lại.

Nhiều commit của một đơn vị: commit có Jaccard (trên tập cặp) ≥ 0,3 là các phương án thay thế nhau (back-port cùng
một bản vá), các nhóm khác nhau là các phần của bản vá; nếu các nhóm không thống nhất, nhãn là **một phần**.

**Cửa sổ đo** (`pipeline.py`): ±6 phiên bản quanh mỗi chỗ lời khai đổi trạng thái; nới rộng tối đa 3 lần khi nhãn
cho thấy mốc thật nằm ngoài cửa sổ. Mỗi tệp được đọc một lần cho mọi đơn vị cùng gói; nội dung thành viên được lưu
nén cục bộ (không công bố).

**Bản vá bị gỡ sau đó**: trong một nhánh phát hành (epoch, major, minor), một bản “còn lỗ hổng” đứng sau một chuyển
“còn lỗ hổng → đã vá” bị hạ xuống “không rõ” (63 phiên bản), vì bản vá có thể đã bị viết lại theo cách khác.

## 5. Đối chiếu và phân loại (`compare.py`)

Chỉ phiên bản có nhãn *đã vá* hoặc *còn lỗ hổng* được so. Khớp: lời khai “bị ảnh hưởng” với nhãn *còn lỗ hổng*, hoặc
“không bị ảnh hưởng” với *đã vá*. Lệch được phân loại:

| Loại | Lời khai | Nhãn | Điều kiện |
|---|---|---|---|
| `missed_fixed` | không bị ảnh hưởng | còn lỗ hổng | có mốc `fixed` cùng nhánh ≤ phiên bản; hoặc nhánh không có mốc, bản ra sau bản vá và một bản sau cùng nhánh đã vá |
| `missed_line` | không bị ảnh hưởng | còn lỗ hổng | nhánh không có mốc nào và bản ra trước bản vá (nhánh đã hết hỗ trợ) |
| `missed_start` | không bị ảnh hưởng | còn lỗ hổng | phiên bản nằm trước mốc `introduced` |
| `alarm_fixed_earlier` | bị ảnh hưởng | đã vá | mốc `fixed` kế tiếp nằm trên phiên bản |
| `alarm_start` | bị ảnh hưởng | đã vá | một bản sau cùng nhánh, trước mốc `fixed` kế tiếp, lại còn lỗ hổng (lỗi hồi quy xuất hiện muộn hơn) |
| `alarm_wide` | bị ảnh hưởng | đã vá | các trường hợp còn lại |
| `missed_prerelease`, `alarm_prerelease` | | | như trên nhưng phiên bản là bản tiền phát hành |

**Xác nhận** (để không nhầm nhánh hết hỗ trợ với lỗi mốc): bỏ sót được xác nhận khi bản tải lên trước ngày tác giả
của commit vá, hoặc một bản sau cùng nhánh đã vá; báo thừa được xác nhận khi bản tải lên sau ngày của commit vá
(`alarm_start` luôn được xác nhận). Kết luận của một đơn vị với một nguồn là loại đã xác nhận đầu tiên theo thứ tự
`missed_fixed, alarm_fixed_earlier, missed_line, missed_start, alarm_start, alarm_wide, missed_prerelease,
alarm_prerelease`; nếu không có thì “lệch nhưng chưa xác nhận”, “khớp”, hoặc “không kết luận được” (không có bản nào
được so).

**Độ lệch** (số bản phát hành bị ghi sai, chỉ bản chính thức, đã xác nhận): với `alarm_fixed_earlier`, từ bản đầu
tiên bị khai là ảnh hưởng mà đã có bản vá đến bản tại mốc `fixed` kế tiếp; với `missed_fixed`, từ bản đầu tiên lời
khai gọi là đã vá (đi lùi trong nhánh từ bản bỏ sót cuối cùng) đến bản đầu tiên của nhánh thật sự có bản vá. Định
nghĩa của `missed_fixed` được sửa trong quá trình làm (bản đầu chỉ đếm từ bản bỏ sót cuối cùng nên luôn ra 1).

## 6. Kiểm tra thủ công mù (`review.py`)

- 44 ca lấy theo tầng với hạt giống 7: 12 `missed_fixed`, 12 `alarm_fixed_earlier`, 6 `missed_line`, 6 `missed_start`,
  4 ca khớp nhãn *đã vá*, 4 ca khớp nhãn *còn lỗ hổng*; thứ tự xáo trộn, mã ca C01–C44.
- Với mỗi ca, người kiểm đọc hunk của commit vá cạnh đoạn tương ứng trong tệp phát hành (neo theo dòng không đổi duy
  nhất), **không thấy nhãn, tầng hay lời khai**; khi cần, đọc thêm tệp phát hành, nội dung commit, ngày commit và ngày
  tải lên. Nhãn và tầng chỉ được ghép sau khi nhận xét đã ghi.
- Hai câu hỏi: (1) *nhãn đúng*: nhãn có khớp với việc thay đổi của commit có/không có trong tệp; (2) *sai lệch có
  thật*: phạm vi của cảnh báo có thật sự sai như công cụ nói; với báo thừa, commit phải là bản vá đầy đủ của chính
  cảnh báo; với bỏ sót có mốc `introduced` muộn hơn phiên bản, tính năng có lỗi phải có mặt trong bản phát hành. Ca
  không quyết được (7) được để trống và không tính vào tỉ lệ. Khoảng tin cậy: Wilson 95 %.
- Kết quả và ghi chú từng ca: `results/manual_review.csv`. Một ca (`C31`) chỉ ra lỗi đọc phạm vi của chính công cụ
  (mục 1), đã sửa; ca đó vẫn được tính là sai lệch không có thật.

## 7. Kiểm tra lại từ mạng (`spotcheck.py`)

`patchpresence spot-check` lấy mẫu có hạt giống: tải lại commit và tính lại chữ ký (phải trùng mã băm), hỏi lại PyPI
tệp phát hành (tên, kích thước, SHA-256 phải trùng) và tính lại số đếm từ thành viên của tệp với chữ ký đã đóng băng
(phải trùng). Mẫu không tải được được báo là “không có”, không phải “không khớp”.

## 8. Tái lập

Các bước cần mạng (`collect`, `signatures`, `measure`) ghi vào `.cache/work`; `freeze` sao sang `results/raw` bằng gzip
tất định (mtime = 0, thứ tự sắp xếp cố định). `compare` và `report` chỉ đọc `results/raw` và đánh giá lại lời khai từ
đơn vị, nên đổi quy tắc đọc phạm vi không cần đo lại. CI chạy `compare` và `report --no-figures` rồi đòi
`git diff --exit-code` trên `results/`, `docs/RESULTS.md` và `README.md`; lấy lại hai cơ sở dữ liệu ở commit ghim và
kiểm `collect` cho đúng các đơn vị đã đóng băng; và chạy `spot-check`.

## 9. Loại trừ

15 đơn vị (260 dòng đo, 12 commit chỉ thuộc các đơn vị đó) bị loại khỏi dữ liệu công bố theo yêu cầu của chủ kho về
các chuỗi tên không đưa vào kho; danh sách là SHA-256 của mã đơn vị trong `data/excluded-units.sha256`, được lập trước
và độc lập với kết quả đo. Phép loại áp dụng khi `freeze`; mọi con số tính trên dữ liệu còn lại. Không ca kiểm tay nào
thuộc các đơn vị bị loại. Số yêu cầu HTTP và dung lượng trong `network.json` là của toàn bộ lần chạy đo.
