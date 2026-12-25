# Đề cương nghiên cứu

**Bản vá có thật trong gói không? Kiểm chứng phạm vi phiên bản của cảnh báo lỗ hổng PyPI ngay trên gói phát hành**

## 1. Bối cảnh và vấn đề

Công cụ phân tích thành phần phần mềm (pip-audit, osv-scanner, Dependabot, …) trả lời câu hỏi “phiên bản tôi đang
dùng có lỗ hổng không” bằng một phép so sánh duy nhất: phiên bản có nằm trong phạm vi “bị ảnh hưởng” của cảnh báo hay
không. Phạm vi đó do con người hoặc công cụ ghi lại, thường từ thẻ git hay ghi chú phát hành, và hầu như không ai kiểm
nó với thứ người dùng thật sự cài: wheel hoặc sdist trên PyPI. Một mốc “đã vá” đặt sớm một bản là một bỏ sót im lặng;
một phạm vi không biết đến bản vá ngược trên nhánh cũ là một báo động thừa khiến người dùng phải nâng cấp không cần
thiết hoặc tắt cảnh báo.

## 2. Khoảng trống

Các hướng gần nhất mà chúng tôi tìm được:

- **Kiểm phiên bản bị ảnh hưởng trên gói đã phát hành (Java).** Gần nhất là Vision
  ([Wu 2024a](https://doi.org/10.1145/3691620.3695516)): chữ ký lỗ hổng và chữ ký bản vá lấy từ commit vá trên GitHub;
  mỗi phiên bản thư viện trên Maven Central được dịch ngược và so khớp qua đồ thị gọi hàm, cắt lát PDG, phân tích taint
  và nhúng câu lệnh. Trên 102 CVE, 79 thư viện, 12.073 phiên bản (nhãn chuẩn dựng tay, có PoC), Vision đạt precision
  0,91 và recall 0,94, cao hơn phạm vi ghi trong NVD, Veracode, GitHub, GitLab và Snyk; các báo cáo gửi GitHub và GitLab
  đã được sửa. Bài không bàn riêng về bản vá ngược, nhánh hết hỗ trợ hay bản tiền phát hành. Một nghiên cứu khác chạy
  259 mã khai thác trên 28.150 phiên bản của 128 thư viện Java để kiểm phiên bản bị ảnh hưởng
  ([Chen Z. 2026](https://arxiv.org/abs/2603.25997) (chưa đọc toàn văn)).
- **Xác định phiên bản bị ảnh hưởng ở mức mã nguồn.** V-SZZ truy commit gây lỗi để suy ra phạm vi bị ảnh hưởng
  ([Bao 2022](https://doi.org/10.1145/3510003.3510113) (chưa đọc toàn văn)); VERCATION kết hợp phân tích tĩnh, mô hình
  ngôn ngữ và phát hiện mã nhân bản ([Cheng 2024](https://arxiv.org/abs/2408.07321) (chưa đọc toàn văn)); một nghiên
  cứu thực nghiệm so 12 công cụ loại này trên 1.128 lỗ hổng C/C++ ([Chen 2025](https://arxiv.org/abs/2509.03876)
  (chưa đọc toàn văn)); công trình cùng nhóm với Vision xác định thư viện và hệ sinh thái bị ảnh hưởng
  ([Wu 2024b](https://doi.org/10.1145/3597503.3639582) (chưa đọc toàn văn)).
- **Kiểm tra sự có mặt của bản vá trong tệp nhị phân.** PPT4J kiểm bản vá trong tệp nhị phân Java
  ([Pan 2024](https://doi.org/10.1145/3597503.3639231) (chưa đọc toàn văn)).
- **Khác biệt giữa mã nguồn và gói Python.** LastPyMile đo khác biệt giữa kho mã và gói PyPI
  ([Vu 2021](https://doi.org/10.1145/3468264.3468592) (chưa đọc toàn văn)), với mục tiêu phát hiện mã bị chèn vào chuỗi
  cung ứng ([Ladisa 2023](https://doi.org/10.1109/sp46215.2023.10179304) (chưa đọc toàn văn)). Alexopoulos và cộng sự
  lần nguồn gốc của thư viện C được đóng kèm trong gói Python để tránh bỏ sót và báo thừa khi bản phân phối đã vá ngược
  ([Alexopoulos 2026](https://arxiv.org/abs/2603.18693) (chưa đọc toàn văn)); mục tiêu là mã ngoài được đóng kèm,
  không phải phạm vi của chính gói.
- **Chất lượng dữ liệu cảnh báo và công cụ quét.** Các công cụ phân tích thành phần cho kết quả khác nhau
  ([Imtiaz 2021](https://doi.org/10.1145/3475716.3475769) (chưa đọc toàn văn);
  [Dann 2022](https://doi.org/10.1109/tse.2021.3101739) (chưa đọc toàn văn)); việc ghép cảnh báo với commit vá là một
  bài toán riêng ([Dunlap 2024](https://doi.org/10.1145/3634737.3657007) (chưa đọc toàn văn)). Các nghiên cứu về lỗ
  hổng trong gói Python ([Ruohonen 2018](https://doi.org/10.1109/iwesep.2018.00013) (chưa đọc toàn văn);
  [Alfadel 2023](https://doi.org/10.1007/s10664-022-10278-4) (chưa đọc toàn văn);
  [Quan 2025](https://arxiv.org/abs/2509.04260) (chưa đọc toàn văn)), về bản phát hành bảo mật
  ([Imtiaz 2023](https://doi.org/10.1109/tse.2022.3181010) (chưa đọc toàn văn)) và về độ trễ, sự tồn tại dai dẳng của
  lỗ hổng trong npm và Maven ([Chinthanet 2021](https://doi.org/10.1007/s10664-021-09951-x) (chưa đọc toàn văn);
  [Zhang 2023](https://doi.org/10.1109/ase56229.2023.00058) (chưa đọc toàn văn)) dùng phạm vi của cảnh báo làm dữ
  liệu đầu vào.

**Khoảng trống.** Kiểm phiên bản bị ảnh hưởng ngay trên gói đã phát hành đã được làm cho Java, trên các tập CVE được
chọn và dựng nhãn chuẩn bằng tay (Vision). Trong phạm vi các tìm kiếm đã làm, chưa có nghiên cứu nào:

1. làm việc này cho PyPI ở quy mô toàn hệ sinh thái (mọi cảnh báo có commit vá dùng được, không chọn lọc), với một phép
   kiểm đủ nhẹ để đọc từng phần hàng chục nghìn tệp phát hành;
2. so sánh hai cơ sở dữ liệu cảnh báo (PyPA và GitHub) trên cùng một tập đơn vị;
3. phân loại sai lệch có xác nhận bằng ngày phát hành, tách lỗi mốc khỏi nhánh hết hỗ trợ, bản vá ngược và bản tiền
   phát hành, những trường hợp mà Vision không bàn tới;
4. đánh giá mù tách độ đúng của phép đo khỏi độ đúng của kết luận về cảnh báo, và chỉ ra rằng commit được cảnh báo
   tham chiếu là nguồn lỗi chính;
5. công bố dữ liệu đóng băng mà CI dựng lại được.

Phần lớn tài liệu trên chưa được đọc toàn văn, nên khả năng chồng lấn một phần chưa được loại trừ hoàn toàn.

## 3. Câu hỏi nghiên cứu

- **RQ1.** Phạm vi phiên bản trong PyPA Advisory Database và GitHub Advisory Database khớp với nội dung tệp phát hành
  đến mức nào?
- **RQ2.** Sai lệch thuộc những loại nào, lệch bao nhiêu bản phát hành, và hai cơ sở dữ liệu khác nhau ra sao?
- **RQ3.** Phép đo trên tệp phát hành đáng tin đến đâu, và giới hạn của nó nằm ở đâu?

## 4. Phương pháp

Chữ ký bản vá là các cặp dòng liên tiếp mà commit vá thêm vào và gỡ ra trong tệp được phát hành; mỗi bản phát hành
quanh các mốc được khai được đọc từng phần bằng HTTP range và gán nhãn; nhãn được đối chiếu với lời khai của từng nguồn
theo quy tắc OSV, sai lệch được phân loại và chỉ được tính khi ngày phát hành xác nhận. Chi tiết: [METHOD.md](METHOD.md).
Kiểm chứng: 44 ca kiểm tay mù theo tầng, kiểm lại từ mạng một mẫu commit và tệp phát hành, tái lập toàn bộ số liệu từ
dữ liệu đóng băng trong CI.

## 5. Kết quả tóm tắt

Xem [RESULTS.md](RESULTS.md) và [FINDINGS.md](FINDINGS.md). Trả lời ngắn: RQ1 — trên các đơn vị có kết luận, phần lớn
khớp (PyPA 2.029/2.736, GitHub 2.504/3.199 đơn vị). RQ2 — mốc “đã vá” của PyPA sớm hơn thực tế ở 72 đơn vị (GitHub: 32),
thường đúng một bản; khoảng 155 đơn vị mỗi nguồn bỏ quên nhánh cũ còn lỗi (Django chiếm khoảng 70); bản vá ngược trên
nhánh cũ thường không được ghi nhận. RQ3 — nhãn đúng ở 44/44 ca kiểm tay; sai lệch loại bỏ sót đúng ở 18/20 ca, nhưng
loại báo thừa chỉ đúng ở 5/10 ca vì cảnh báo hay tham chiếu commit không phải bản vá (commit gây lỗi, bản vá trước chưa
đầy đủ, commit không liên quan).

## 6. Đe doạ tính hợp lệ

- **Commit được tham chiếu** có thể không phải bản vá; đây là giới hạn lớn nhất với loại báo thừa (mục 5).
- **Có mã của bản vá chưa chắc là hết lỗi**, thiếu mã chưa chắc là có lỗi (tính năng có lỗi có thể chưa tồn tại).
- **Phạm vi bao phủ**: chỉ các lỗ hổng có commit vá trên GitHub chạm tới tệp được phát hành; 4.547/8.470 đơn vị không
  có commit vá dùng được. Kết quả không đại diện cho các lỗ hổng chỉ vá trong mã C hay không có commit công khai.
- **Chọn tệp**: mỗi phiên bản chỉ đo một tệp (ưu tiên wheel thuần Python); các wheel khác của cùng phiên bản có thể khác.
- **Kiểm tay**: một người kiểm, cỡ mẫu nhỏ (khoảng tin cậy rộng), mẫu phân tầng nên không ước lượng được độ chính xác
  trên toàn bộ dữ liệu; 7 ca không quyết được.
- **Thời điểm**: cả hai cơ sở dữ liệu thay đổi hằng ngày; kết quả gắn với hai commit đã ghim (2026-12-25).
- **Loại trừ**: 15 đơn vị bị loại khỏi dữ liệu công bố (xem NOTICE), không phụ thuộc kết quả.

## 7. Đóng góp

1. Phép kiểm phạm vi phiên bản của cảnh báo trên tệp phát hành, đọc từng phần, chạy được ở quy mô toàn bộ PyPI.
2. Phân loại sai lệch có xác nhận bằng ngày phát hành, tách lỗi mốc khỏi nhánh hết hỗ trợ và bản tiền phát hành.
3. Bộ dữ liệu đóng băng, tái lập được, kèm danh sách ứng viên sửa có bằng chứng (tên tệp, SHA-256).
4. Đánh giá mù cho thấy chỗ phương pháp mạnh (bỏ sót) và chỗ yếu (báo thừa do tham chiếu commit sai), cùng các ví dụ cụ
   thể cho người bảo trì cơ sở dữ liệu.

## 8. Hướng tiếp theo

Kiểm commit được tham chiếu trước khi dùng (phân biệt commit vá, commit gây lỗi, commit trộn); đo mọi tệp của một
phiên bản; mở rộng sang npm và crates.io; gửi các ứng viên sửa đã kiểm cho người bảo trì PyPA và GitHub.

## Tài liệu tham khảo

Wu 2024a được đọc qua bản tóm tắt tự động của toàn văn (không phải văn bản gốc), nên con số cụ thể cần đối chiếu với bài gốc trước khi dùng lại. Các tài liệu khác chưa được đọc toàn văn; mô tả dựa vào tiêu đề và tóm tắt.

- Alexopoulos và cs. (2026). The Bourne Identity: Provenance-Aware Vulnerability Analysis for Python Applications.
  arXiv:2603.18693. [Alexopoulos 2026](https://arxiv.org/abs/2603.18693) (chưa đọc toàn văn)
- Alfadel, Costa, Shihab (2023). Empirical analysis of security vulnerabilities in Python packages. Empirical Software
  Engineering. [Alfadel 2023](https://doi.org/10.1007/s10664-022-10278-4) (chưa đọc toàn văn)
- Bao và cs. (2022). V-SZZ: automatic identification of version ranges affected by CVE vulnerabilities. ICSE 2022.
  [Bao 2022](https://doi.org/10.1145/3510003.3510113) (chưa đọc toàn văn)
- Chen và cs. (2025). Vulnerability-Affected Versions Identification: How Far Are We? arXiv:2509.03876.
  [Chen 2025](https://arxiv.org/abs/2509.03876) (chưa đọc toàn văn)
- Cheng và cs. (2024). VERCATION: Precise Vulnerable Open-source Software Version Identification based on Static
  Analysis and LLM. arXiv:2408.07321. [Cheng 2024](https://arxiv.org/abs/2408.07321) (chưa đọc toàn văn)
- Chen Z. và cs. (2026). Assessing the Cross-Version Applicability of Java Library Vulnerability Exploits.
  arXiv:2603.25997 (ASE 2026). [Chen Z. 2026](https://arxiv.org/abs/2603.25997) (chưa đọc toàn văn)
- Chinthanet và cs. (2021). Lags in the release, adoption, and propagation of npm vulnerability fixes. Empirical
  Software Engineering. [Chinthanet 2021](https://doi.org/10.1007/s10664-021-09951-x) (chưa đọc toàn văn)
- Dann và cs. (2022). Identifying Challenges for OSS Vulnerability Scanners – A Study & Test Suite. IEEE TSE.
  [Dann 2022](https://doi.org/10.1109/tse.2021.3101739) (chưa đọc toàn văn)
- Dunlap và cs. (2024). VFCFinder: Pairing Security Advisories and Patches. ASIA CCS 2024.
  [Dunlap 2024](https://doi.org/10.1145/3634737.3657007) (chưa đọc toàn văn)
- Imtiaz, Thorn, Williams (2021). A comparative study of vulnerability reporting by software composition analysis
  tools. ESEM 2021. [Imtiaz 2021](https://doi.org/10.1145/3475716.3475769) (chưa đọc toàn văn)
- Imtiaz, Khanom, Williams (2023). Open or Sneaky? Fast or Slow? Light or Heavy?: Investigating Security Releases of
  Open Source Packages. IEEE TSE. [Imtiaz 2023](https://doi.org/10.1109/tse.2022.3181010) (chưa đọc toàn văn)
- Ladisa và cs. (2023). SoK: Taxonomy of Attacks on Open-Source Software Supply Chains. IEEE S&P 2023.
  [Ladisa 2023](https://doi.org/10.1109/sp46215.2023.10179304) (chưa đọc toàn văn)
- Pan và cs. (2024). PPT4J: Patch Presence Test for Java Binaries. ICSE 2024.
  [Pan 2024](https://doi.org/10.1145/3597503.3639231) (chưa đọc toàn văn)
- Quan và cs. (2025). An Empirical Study of Vulnerabilities in Python Packages and Their Detection. arXiv:2509.04260.
  [Quan 2025](https://arxiv.org/abs/2509.04260) (chưa đọc toàn văn)
- Ruohonen (2018). An Empirical Analysis of Vulnerabilities in Python Packages for Web Applications. IWESEP 2018.
  [Ruohonen 2018](https://doi.org/10.1109/iwesep.2018.00013) (chưa đọc toàn văn)
- Vu và cs. (2021). LastPyMile: identifying the discrepancy between sources and packages. ESEC/FSE 2021.
  [Vu 2021](https://doi.org/10.1145/3468264.3468592) (chưa đọc toàn văn)
- Wu và cs. (2024a). Vision: Identifying Affected Library Versions for Open Source Software Vulnerabilities. ASE 2024.
  [Wu 2024a](https://doi.org/10.1145/3691620.3695516)
- Wu và cs. (2024b). Identifying Affected Libraries and Their Ecosystems for Open Source Software Vulnerabilities.
  ICSE 2024. [Wu 2024b](https://doi.org/10.1145/3597503.3639582) (chưa đọc toàn văn)
- Zhang và cs. (2023). Mitigating Persistence of Open-Source Vulnerabilities in Maven Ecosystem. ASE 2023.
  [Zhang 2023](https://doi.org/10.1109/ase56229.2023.00058) (chưa đọc toàn văn)
