"""docs/RESULTS.md and the README block, written from results/ (Vietnamese)."""

from __future__ import annotations

from .figures import KIND_VI, SIG_VI, SOURCE_VI, STATUS_VI, STRATA

SOURCES = ("pypa_range", "pypa_versions", "ghsa_range")
KINDS = ("missed_fixed", "missed_line", "missed_start", "missed_prerelease",
         "alarm_fixed_earlier", "alarm_start", "alarm_wide", "alarm_prerelease")
CAUSE_VI = {
    "boundary-too-early": "mốc ‘đã vá’ đặt sớm hơn bản có bản vá",
    "boundary-too-late": "mốc ‘đã vá’ đặt muộn hơn bản có bản vá",
    "start-too-late": "mốc ‘bắt đầu’ đặt muộn hơn bản đã có mã lỗi",
    "line-unlisted": "nhánh phát hành cũ không được liệt kê",
    "backport-unlisted": "bản vá ngược (backport) trên nhánh cũ không được ghi nhận",
    "introducing-commit": "commit được tham chiếu là commit gây lỗi, không phải commit vá",
    "non-fix-commit": "commit được tham chiếu không phải bản vá",
    "incomplete-earlier-fix": "commit được tham chiếu là bản vá trước, chưa đầy đủ",
    "feature-not-present": "tính năng có lỗi chưa tồn tại trong bản phát hành",
    "range-tie-artifact": "lỗi đọc phạm vi của chính công cụ (đã sửa)",
    "feature-history-unchecked": "chưa kiểm được lịch sử của tính năng có lỗi",
    "commit-unclear": "chưa rõ commit có phải bản vá của chính cảnh báo này",
    "doc-only-fix": "bản ‘vá’ chỉ sửa tài liệu",
}


def n(x: int) -> str:
    return f"{x:,}".replace(",", ".")


def p(x: float | None) -> str:
    return "–" if x is None else f"{x:.2f}".replace(".", ",")


def ci(c: list | tuple) -> str:
    return f"[{p(c[0])}; {p(c[1])}]"


def _table(head: list[str], rows: list[list[str]]) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out + [""]


def write(S: dict, corrections: list[dict], path, figdir: str = "figures") -> None:
    ul, vl, mr = S["unit_level"], S["version_level"], S.get("manual_review", {})
    gb = f"{S['network']['bytes'] / 1e9:.1f}".replace(".", ",")
    L = ["# Kết quả", "",
         "*Tệp này được sinh tự động bởi `patchpresence report` từ `results/summary.json`; đừng sửa tay.*", "",
         "## Nguồn dữ liệu", ""]
    L += _table(["Cơ sở dữ liệu", "Commit được ghim", "Ngày"],
                [[k, f"`{v['commit'][:12]}`", v["date"]] for k, v in sorted(S.get("sources", {}).items())])
    L += ["## Phạm vi", "",
          f"{n(S['units'])} đơn vị (một lỗ hổng trong một gói), {n(S['units_with_commit'])} đơn vị có ít nhất một "
          f"commit vá được tham chiếu; {n(S['versions_measured'])} cặp (đơn vị, phiên bản) đã được đo trên tệp "
          f"phát hành; lần chạy đo dùng {n(S['network']['requests'])} yêu cầu HTTP và {gb} GB "
          "(đọc từng phần bằng HTTP range).", "",
          f"![Phạm vi]({figdir}/fig1_coverage.png)", "",
          "Hình 1. (a) Mỗi đơn vị đi được đến đâu trong quy trình; (b) trạng thái chữ ký của mỗi commit vá được "
          "tham chiếu.", ""]
    L += _table(["Trạng thái đơn vị", "Số đơn vị"],
                [[STATUS_VI.get(k, k), n(v)] for k, v in sorted(S["unit_status"].items(), key=lambda kv: -kv[1])])
    L += _table(["Trạng thái chữ ký commit", "Số commit"],
                [[SIG_VI.get(k, k), n(v)] for k, v in sorted(S["signatures"].items(), key=lambda kv: -kv[1])])
    L += ["## Nhãn của từng phiên bản", ""]
    L += _table(["Nhãn", "Số phiên bản"], [[k, n(v)] for k, v in sorted(S["labels_final"].items(), key=lambda kv: -kv[1])])
    L += [f"{n(S['later_changes'])} phiên bản ‘còn lỗ hổng’ đứng sau một bản đã vá trong cùng nhánh được hạ xuống "
          "‘không rõ’ (bản vá bị gỡ hoặc viết lại sau đó).", "",
          "## Kết luận ở cấp đơn vị", "",
          "Mỗi đơn vị nhận một kết luận cho mỗi nguồn: loại sai lệch đã xác nhận đầu tiên theo thứ tự trong "
          "bảng, hoặc ‘khớp’, ‘lệch nhưng chưa xác nhận’, ‘không kết luận được’.", "",
          f"![Kết luận]({figdir}/fig2_verdicts.png)", "",
          "Hình 2. Số đơn vị theo loại sai lệch, PyPA (phạm vi) và GitHub Advisory Database; tiêu đề mỗi ô ghi số "
          "đơn vị khớp trên số đơn vị có kết luận.", ""]
    rows = [[KIND_VI[k], *[n(ul[s].get(k, 0)) for s in SOURCES]] for k in KINDS]
    rows += [["Lệch nhưng chưa xác nhận", *[n(ul[s].get("unconfirmed", 0)) for s in SOURCES]],
             ["Khớp", *[n(ul[s].get("consistent", 0)) for s in SOURCES]],
             ["Không kết luận được", *[n(ul[s].get("inconclusive", 0)) for s in SOURCES]]]
    L += _table(["Kết luận", *[SOURCE_VI[s] for s in SOURCES]], rows)
    L += ["## Ở cấp phiên bản", "", "Số cặp (đơn vị, phiên bản); trong ngoặc là số chưa xác nhận.", ""]
    rows = [[KIND_VI[k], *[f"{n(vl[s].get(k, 0))} ({n(vl[s].get(k + ' (unconfirmed)', 0))})" for s in SOURCES]]
            for k in KINDS]
    rows.append(["Khớp", *[n(vl[s].get("agree", 0)) for s in SOURCES]])
    L += _table(["Loại", *[SOURCE_VI[s] for s in SOURCES]], rows)
    L += ["## Mốc sai bao nhiêu bản phát hành", "",
          f"![Độ lệch]({figdir}/fig3_offsets.png)", "",
          "Hình 3. Số bản phát hành mà một mốc ‘đã vá’ ghi sai, chỉ tính các sai lệch đã xác nhận trên bản phát "
          "hành chính thức.", ""]
    rows = []
    for s in SOURCES:
        for kind in ("alarm_fixed_earlier", "missed_fixed"):
            d = S["offsets"][s][kind]
            rows.append([SOURCE_VI[s], KIND_VI[kind], *[n(d.get(str(i), 0)) for i in range(1, 7)]])
    L += _table(["Nguồn", "Loại", "1", "2", "3", "4", "5", "≥6"], rows)
    pairs = sorted(S["pypa_vs_ghsa"].items(), key=lambda kv: -kv[1])
    rows = []
    for key, c in pairs:
        a, b = (x.strip() for x in key.split("|"))
        if a == b:
            continue
        rows.append([KIND_VI.get(a, a), KIND_VI.get(b, b), n(c)])
    L += ["## PyPA và GitHub nói khác nhau", "",
          "Các cặp kết luận khác nhau thường gặp nhất cho cùng một đơn vị (PyPA phạm vi | GitHub).", ""]
    L += _table(["PyPA (phạm vi)", "GitHub Advisory Database", "Số đơn vị"], rows[:12])
    if mr:
        a, m, al = mr["all cases"], mr["all misses"], mr["all alarms"]
        L += ["## Kiểm tra thủ công mù", "",
              f"{a['cases']} trường hợp, lấy mẫu phân tầng (hạt giống 7), đọc mã của tệp phát hành và commit mà không "
              "biết nhãn hay tầng; chỉ ghép với nhãn sau khi đã ghi nhận xét (`results/manual_review.csv`). "
              "‘Nhãn đúng’: nhãn khớp với việc thay đổi của commit có hay không có trong tệp. ‘Sai lệch có thật’: "
              "phạm vi của cảnh báo thật sự sai như công cụ nói; với báo thừa, commit phải là bản vá đầy đủ.", "",
              f"![Kiểm tra thủ công]({figdir}/fig4_review.png)", "",
              "Hình 4. Tỉ lệ đúng theo tầng, với khoảng Wilson 95 %; số bên phải là số đúng trên số đã phán.", ""]
        rows = []
        for st, name in STRATA:
            x = mr.get(st)
            if not x:
                continue
            rows.append([name, n(x["cases"]), f"{x['label_correct']}/{x['judged']}", ci(x["label_ci95"]),
                         f"{x['finding_correct']}/{x['finding_judged']}" if x["finding_judged"] else "–",
                         ci(x["finding_ci95"]) if x["finding_judged"] else "–"])
        for key, name in (("all misses", "Mọi loại bỏ sót"), ("all alarms", "Mọi loại báo thừa"),
                          ("all cases", "Tất cả")):
            x = mr[key]
            rows.append([f"**{name}**", n(x["cases"]), f"{x['label_correct']}/{x['judged']}", ci(x["label_ci95"]),
                         f"{x['finding_correct']}/{x['finding_judged']}", ci(x["finding_ci95"])])
        L += _table(["Tầng", "Ca", "Nhãn đúng", "KTC 95 %", "Sai lệch có thật", "KTC 95 %"], rows)
        causes: dict[str, int] = {}
        for st, _ in STRATA:
            for c, k in mr.get(st, {}).get("causes", {}).items():
                causes[c] = causes.get(c, 0) + k
        L += _table(["Nguyên nhân (theo nhận xét)", "Số ca"],
                    [[CAUSE_VI.get(c, c), n(k)] for c, k in sorted(causes.items(), key=lambda kv: -kv[1])])
        L += [f"Nhãn đúng ở cả {a['label_correct']}/{a['judged']} ca, nhưng chỉ {al['finding_correct']}/"
              f"{al['finding_judged']} báo thừa là sai lệch có thật (bỏ sót: {m['finding_correct']}/"
              f"{m['finding_judged']}). Báo thừa sai khi cảnh báo tham chiếu một commit không phải bản vá "
              "(commit gây lỗi, bản vá trước chưa đầy đủ, commit không liên quan); vì vậy danh sách báo thừa là "
              "danh sách cần người xem lại, không phải bản sửa tự động.", ""]
    L += ["## Ứng viên sửa", "",
          f"`results/corrections.json` liệt kê {n(len(corrections))} đơn vị có sai lệch nghiêm trọng đã xác nhận, kèm "
          "tên tệp, SHA-256 và phiên bản làm bằng chứng. Đây là ứng viên để người bảo trì cơ sở dữ liệu xem lại.", ""]
    path.write_text("\n".join(L).rstrip() + "\n", encoding="utf-8")


def readme_block(S: dict) -> str:
    ul, mr = S["unit_level"], S.get("manual_review", {})
    pr, gh = ul["pypa_range"], ul["ghsa_range"]

    def dec(v):
        return sum(c for k, c in v.items() if k != "inconclusive")

    lines = [f"- {n(S['units'])} đơn vị (lỗ hổng × gói) từ PyPA và GitHub Advisory Database; "
             f"{n(S['unit_status'].get('measured', 0))} đơn vị đo được trên {n(S['versions_measured'])} cặp "
             "(đơn vị, phiên bản) của tệp phát hành thật trên PyPI.",
             f"- Khớp với tệp phát hành: PyPA {n(pr.get('consistent', 0))}/{n(dec(pr))} đơn vị, GitHub "
             f"{n(gh.get('consistent', 0))}/{n(dec(gh))}.",
             f"- Mốc ‘đã vá’ đặt sớm hơn bản có bản vá (bỏ sót): PyPA {n(pr.get('missed_fixed', 0))}, GitHub "
             f"{n(gh.get('missed_fixed', 0))} đơn vị; nhánh cũ không được liệt kê: PyPA {n(pr.get('missed_line', 0))}, "
             f"GitHub {n(gh.get('missed_line', 0))}.",
             f"- Bản vá có sớm hơn mốc ‘đã vá’ (báo thừa): PyPA {n(pr.get('alarm_fixed_earlier', 0))}, GitHub "
             f"{n(gh.get('alarm_fixed_earlier', 0))} đơn vị."]
    if mr:
        a, m, al = mr["all cases"], mr["all misses"], mr["all alarms"]
        lines.append(f"- Kiểm tra thủ công mù {a['cases']} ca: nhãn đúng {a['label_correct']}/{a['judged']}; sai lệch có "
                     f"thật ở {m['finding_correct']}/{m['finding_judged']} ca bỏ sót nhưng chỉ {al['finding_correct']}/"
                     f"{al['finding_judged']} ca báo thừa (commit được tham chiếu không phải bản vá).")
    return "\n".join(lines)
