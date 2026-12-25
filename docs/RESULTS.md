# Kết quả

*Tệp này được sinh tự động bởi `patchpresence report` từ `results/summary.json`; đừng sửa tay.*

## Nguồn dữ liệu

| Cơ sở dữ liệu | Commit được ghim | Ngày |
|---|---|---|
| advisory-database | `0fb064982834` | 2026-12-25 |
| pypa-advisory-database | `9b4230166458` | 2026-12-25 |

## Phạm vi

8.470 đơn vị (một lỗ hổng trong một gói), 5.597 đơn vị có ít nhất một commit vá được tham chiếu; 67.405 cặp (đơn vị, phiên bản) đã được đo trên tệp phát hành; lần chạy đo dùng 92.683 yêu cầu HTTP và 21,1 GB (đọc từng phần bằng HTTP range).

![Phạm vi](figures/fig1_coverage.png)

Hình 1. (a) Mỗi đơn vị đi được đến đâu trong quy trình; (b) trạng thái chữ ký của mỗi commit vá được tham chiếu.

| Trạng thái đơn vị | Số đơn vị |
|---|---|
| Không có commit vá dùng được | 4.547 |
| Đã đo trên tệp phát hành | 3.655 |
| Không có mốc nào trong các bản đã phát hành | 224 |
| Gói không có trên PyPI | 42 |
| Không có tệp phát hành dùng được | 2 |

| Trạng thái chữ ký commit | Số commit |
|---|---|
| Có chữ ký | 4.623 |
| Không đổi tệp nào được phát hành | 1.002 |
| Không tải được commit | 30 |
| Commit không có cha | 12 |
| Quá nhiều tệp | 8 |
| Không có dòng đủ thông tin | 5 |

## Nhãn của từng phiên bản

| Nhãn | Số phiên bản |
|---|---|
| vulnerable | 22.156 |
| unclear | 18.020 |
| patched | 17.593 |
| absent | 6.339 |
| partial | 3.216 |
| error | 81 |

63 phiên bản ‘còn lỗ hổng’ đứng sau một bản đã vá trong cùng nhánh được hạ xuống ‘không rõ’ (bản vá bị gỡ hoặc viết lại sau đó).

## Kết luận ở cấp đơn vị

Mỗi đơn vị nhận một kết luận cho mỗi nguồn: loại sai lệch đã xác nhận đầu tiên theo thứ tự trong bảng, hoặc ‘khớp’, ‘lệch nhưng chưa xác nhận’, ‘không kết luận được’.

![Kết luận](figures/fig2_verdicts.png)

Hình 2. Số đơn vị theo loại sai lệch, PyPA (phạm vi) và GitHub Advisory Database; tiêu đề mỗi ô ghi số đơn vị khớp trên số đơn vị có kết luận.

| Kết luận | PyPA (phạm vi) | PyPA (danh sách phiên bản) | GitHub Advisory Database |
|---|---|---|---|
| Bỏ sót: mốc ‘đã vá’ quá sớm | 72 | 71 | 32 |
| Bỏ sót: nhánh không được liệt kê | 154 | 154 | 159 |
| Bỏ sót: mốc ‘bắt đầu’ quá muộn | 20 | 21 | 25 |
| Bỏ sót: bản tiền phát hành | 142 | 143 | 171 |
| Báo thừa: bản vá có sớm hơn | 131 | 128 | 115 |
| Báo thừa: mốc ‘bắt đầu’ quá sớm | 0 | 0 | 1 |
| Báo thừa: phạm vi quá rộng | 15 | 13 | 6 |
| Báo thừa: bản tiền phát hành | 148 | 148 | 155 |
| Lệch nhưng chưa xác nhận | 25 | 42 | 31 |
| Khớp | 2.029 | 2.017 | 2.504 |
| Không kết luận được | 370 | 370 | 405 |

## Ở cấp phiên bản

Số cặp (đơn vị, phiên bản); trong ngoặc là số chưa xác nhận.

| Loại | PyPA (phạm vi) | PyPA (danh sách phiên bản) | GitHub Advisory Database |
|---|---|---|---|
| Bỏ sót: mốc ‘đã vá’ quá sớm | 175 (94) | 174 (94) | 61 (97) |
| Bỏ sót: nhánh không được liệt kê | 760 (114) | 759 (162) | 789 (117) |
| Bỏ sót: mốc ‘bắt đầu’ quá muộn | 116 (0) | 122 (0) | 136 (0) |
| Bỏ sót: bản tiền phát hành | 1.570 (22) | 1.564 (23) | 1.118 (43) |
| Báo thừa: bản vá có sớm hơn | 384 (12) | 375 (12) | 339 (21) |
| Báo thừa: mốc ‘bắt đầu’ quá sớm | 0 (0) | 0 (0) | 1 (0) |
| Báo thừa: phạm vi quá rộng | 96 (0) | 83 (0) | 41 (0) |
| Báo thừa: bản tiền phát hành | 408 (1) | 393 (1) | 421 (4) |
| Khớp | 31.041 | 31.059 | 36.370 |

## Mốc sai bao nhiêu bản phát hành

![Độ lệch](figures/fig3_offsets.png)

Hình 3. Số bản phát hành mà một mốc ‘đã vá’ ghi sai, chỉ tính các sai lệch đã xác nhận trên bản phát hành chính thức.

| Nguồn | Loại | 1 | 2 | 3 | 4 | 5 | ≥6 |
|---|---|---|---|---|---|---|---|
| PyPA (phạm vi) | Báo thừa: bản vá có sớm hơn | 54 | 18 | 12 | 13 | 8 | 28 |
| PyPA (phạm vi) | Bỏ sót: mốc ‘đã vá’ quá sớm | 30 | 3 | 2 | 1 | 2 | 6 |
| PyPA (danh sách phiên bản) | Báo thừa: bản vá có sớm hơn | 54 | 16 | 11 | 13 | 8 | 28 |
| PyPA (danh sách phiên bản) | Bỏ sót: mốc ‘đã vá’ quá sớm | 29 | 3 | 2 | 1 | 2 | 6 |
| GitHub Advisory Database | Báo thừa: bản vá có sớm hơn | 47 | 17 | 11 | 13 | 6 | 23 |
| GitHub Advisory Database | Bỏ sót: mốc ‘đã vá’ quá sớm | 9 | 1 | 2 | 0 | 1 | 1 |

## PyPA và GitHub nói khác nhau

Các cặp kết luận khác nhau thường gặp nhất cho cùng một đơn vị (PyPA phạm vi | GitHub).

| PyPA (phạm vi) | GitHub Advisory Database | Số đơn vị |
|---|---|---|
| Bỏ sót: mốc ‘đã vá’ quá sớm | consistent | 35 |
| Báo thừa: bản vá có sớm hơn | consistent | 26 |
| Bỏ sót: nhánh không được liệt kê | consistent | 20 |
| Báo thừa: bản tiền phát hành | consistent | 19 |
| Bỏ sót: bản tiền phát hành | consistent | 18 |
| Bỏ sót: nhánh không được liệt kê | Bỏ sót: bản tiền phát hành | 15 |
| consistent | Bỏ sót: nhánh không được liệt kê | 9 |
| Báo thừa: phạm vi quá rộng | consistent | 8 |
| consistent | Báo thừa: bản vá có sớm hơn | 8 |
| consistent | Báo thừa: bản tiền phát hành | 5 |
| consistent | Bỏ sót: mốc ‘bắt đầu’ quá muộn | 5 |
| Báo thừa: bản vá có sớm hơn | Bỏ sót: bản tiền phát hành | 4 |

## Kiểm tra thủ công mù

44 trường hợp, lấy mẫu phân tầng (hạt giống 7), đọc mã của tệp phát hành và commit mà không biết nhãn hay tầng; chỉ ghép với nhãn sau khi đã ghi nhận xét (`results/manual_review.csv`). ‘Nhãn đúng’: nhãn khớp với việc thay đổi của commit có hay không có trong tệp. ‘Sai lệch có thật’: phạm vi của cảnh báo thật sự sai như công cụ nói; với báo thừa, commit phải là bản vá đầy đủ.

![Kiểm tra thủ công](figures/fig4_review.png)

Hình 4. Tỉ lệ đúng theo tầng, với khoảng Wilson 95 %; số bên phải là số đúng trên số đã phán.

| Tầng | Ca | Nhãn đúng | KTC 95 % | Sai lệch có thật | KTC 95 % |
|---|---|---|---|---|---|
| Khớp, nhãn ‘còn lỗ hổng’ | 4 | 4/4 | [0,51; 1,00] | – | – |
| Khớp, nhãn ‘đã vá’ | 4 | 4/4 | [0,51; 1,00] | – | – |
| Bỏ sót: mốc ‘đã vá’ quá sớm | 12 | 12/12 | [0,76; 1,00] | 10/11 | [0,62; 0,98] |
| Bỏ sót: nhánh không được liệt kê | 6 | 6/6 | [0,61; 1,00] | 5/5 | [0,57; 1,00] |
| Bỏ sót: mốc ‘bắt đầu’ quá muộn | 6 | 6/6 | [0,61; 1,00] | 3/4 | [0,30; 0,95] |
| Báo thừa: bản vá có sớm hơn | 12 | 12/12 | [0,76; 1,00] | 5/10 | [0,24; 0,76] |
| **Mọi loại bỏ sót** | 24 | 24/24 | [0,86; 1,00] | 18/20 | [0,70; 0,97] |
| **Mọi loại báo thừa** | 12 | 12/12 | [0,76; 1,00] | 5/10 | [0,24; 0,76] |
| **Tất cả** | 44 | 44/44 | [0,92; 1,00] | 23/30 | [0,59; 0,88] |

| Nguyên nhân (theo nhận xét) | Số ca |
|---|---|
| mốc ‘đã vá’ đặt sớm hơn bản có bản vá | 10 |
| mốc ‘bắt đầu’ đặt muộn hơn bản đã có mã lỗi | 6 |
| chưa kiểm được lịch sử của tính năng có lỗi | 3 |
| bản vá ngược (backport) trên nhánh cũ không được ghi nhận | 3 |
| nhánh phát hành cũ không được liệt kê | 2 |
| mốc ‘đã vá’ đặt muộn hơn bản có bản vá | 2 |
| chưa rõ commit có phải bản vá của chính cảnh báo này | 2 |
| commit được tham chiếu là commit gây lỗi, không phải commit vá | 2 |
| commit được tham chiếu không phải bản vá | 2 |
| bản ‘vá’ chỉ sửa tài liệu | 1 |
| lỗi đọc phạm vi của chính công cụ (đã sửa) | 1 |
| tính năng có lỗi chưa tồn tại trong bản phát hành | 1 |
| commit được tham chiếu là bản vá trước, chưa đầy đủ | 1 |

Nhãn đúng ở cả 44/44 ca, nhưng chỉ 5/10 báo thừa là sai lệch có thật (bỏ sót: 18/20). Báo thừa sai khi cảnh báo tham chiếu một commit không phải bản vá (commit gây lỗi, bản vá trước chưa đầy đủ, commit không liên quan); vì vậy danh sách báo thừa là danh sách cần người xem lại, không phải bản sửa tự động.

## Ứng viên sửa

`results/corrections.json` liệt kê 465 đơn vị có sai lệch nghiêm trọng đã xác nhận, kèm tên tệp, SHA-256 và phiên bản làm bằng chứng. Đây là ứng viên để người bảo trì cơ sở dữ liệu xem lại.
