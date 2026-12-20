from pathlib import Path
from datetime import date
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Preformatted, HRFlowable, KeepTogether
)

OUT = Path(r"C:\Users\manish saini\Desktop\APK")
DETAIL = OUT / "MBA_Test_Drone_Analysis_Report.pdf"
SUMMARY = OUT / "MBA_Test_Drone_Executive_Summary.pdf"

APK_SHA = "d5d87bb8674f5ad2d9aa575f973c6d9578e419994521f9a1fc07f9bd303f30d2"
DEX1_SHA = "063a1b92a8be14ba8746b2b7758c6404f676c7e7cd7af0bd8b4e148d1639d1dc"
DEX2_SHA = "ba5b089b360c4f0d313b4a647781971f9ab92f3f87516e4fb1ab6a10eb66362c"
TODAY = date.today().isoformat()

NAVY = HexColor("#123B5D")
BLUE = HexColor("#1F4E79")
LIGHT = HexColor("#F2F5F8")
MID = HexColor("#D7E0E8")
DARK = HexColor("#1B2733")
GREY = HexColor("#5B6773")
GREEN = HexColor("#1E6B3A")
RED = HexColor("#9B2226")

styles = getSampleStyleSheet()
styles.add(ParagraphStyle(
    name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold",
    fontSize=25, leading=30, textColor=NAVY, alignment=TA_LEFT,
    spaceAfter=8
))
styles.add(ParagraphStyle(
    name="ReportSubtitle", parent=styles["Normal"], fontName="Helvetica",
    fontSize=11.5, leading=16, textColor=GREY, alignment=TA_LEFT,
    spaceAfter=10
))
styles.add(ParagraphStyle(
    name="H1x", parent=styles["Heading1"], fontName="Helvetica-Bold",
    fontSize=15.5, leading=19, textColor=NAVY, spaceBefore=12, spaceAfter=7
))
styles.add(ParagraphStyle(
    name="H2x", parent=styles["Heading2"], fontName="Helvetica-Bold",
    fontSize=11.5, leading=14, textColor=BLUE, spaceBefore=9, spaceAfter=5
))
styles.add(ParagraphStyle(
    name="Bodyx", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=9.2, leading=12.6, textColor=DARK, spaceAfter=5
))
styles.add(ParagraphStyle(
    name="Smallx", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=7.8, leading=10.0, textColor=DARK, spaceAfter=2
))
styles.add(ParagraphStyle(
    name="Tinyx", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=7.0, leading=8.8, textColor=DARK, spaceAfter=1
))
styles.add(ParagraphStyle(
    name="TableHead", parent=styles["BodyText"], fontName="Helvetica-Bold",
    fontSize=7.8, leading=9.6, textColor=colors.white, spaceAfter=0
))
styles.add(ParagraphStyle(
    name="Bulletx", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=9.0, leading=12.0, textColor=DARK, leftIndent=15,
    bulletIndent=4, spaceAfter=2
))
styles.add(ParagraphStyle(
    name="Codex", parent=styles["Code"], fontName="Courier",
    fontSize=7.2, leading=9.2, textColor=DARK, leftIndent=6,
    rightIndent=6, spaceBefore=2, spaceAfter=6, backColor=LIGHT,
    borderColor=MID, borderWidth=0.4, borderPadding=5,
    splitLongWords=1
))
styles.add(ParagraphStyle(
    name="QuoteBox", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=8.8, leading=12.2, textColor=DARK, leftIndent=7,
    rightIndent=7, spaceBefore=4, spaceAfter=4
))


def P(text, style="Bodyx"):
    return Paragraph(escape(str(text)).replace("\n", "<br/>"), styles[style])


def B(text):
    return Paragraph(escape(str(text)), styles["Bulletx"], bulletText="-")


def code(lines):
    return Preformatted("\n".join(lines), styles["Codex"])


def cell(text, style="Smallx"):
    if isinstance(text, Paragraph):
        return text
    return P(text, style)


def table(rows, widths, header=True, align="LEFT"):
    data = []
    for r, row in enumerate(rows):
        outrow = []
        for c in row:
            if isinstance(c, Paragraph):
                outrow.append(c)
            elif header and r == 0:
                outrow.append(Paragraph(escape(str(c)), styles["TableHead"]))
            else:
                outrow.append(P(c, "Smallx"))
        data.append(outrow)
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0, hAlign=align)
    ts = [
        ("GRID", (0, 0), (-1, -1), 0.35, MID),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        ts += [
            ("BACKGROUND", (0, 0), (-1, 0), BLUE),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, HexColor("#F7F9FB")]),
        ]
    else:
        ts += [("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, HexColor("#F7F9FB")])]
    t.setStyle(TableStyle(ts))
    return t


def divider():
    return HRFlowable(width="100%", thickness=0.5, color=MID, spaceBefore=4, spaceAfter=5)


def make_footer(title, label):
    def footer(canvas, doc):
        canvas.saveState()
        canvas.setTitle(title)
        canvas.setAuthor("APK Analysis")
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(1.7 * cm, 1.15 * cm, label)
        canvas.drawRightString(A4[0] - 1.7 * cm, 1.15 * cm, f"Page {doc.page}")
        canvas.setStrokeColor(MID)
        canvas.setLineWidth(0.4)
        canvas.line(1.7 * cm, 1.5 * cm, A4[0] - 1.7 * cm, 1.5 * cm)
        canvas.restoreState()
    return footer


def build(path, story, title, label):
    doc = SimpleDocTemplate(
        str(path), pagesize=A4,
        leftMargin=1.7 * cm, rightMargin=1.7 * cm,
        topMargin=1.55 * cm, bottomMargin=1.8 * cm,
        title=title, author="APK Analysis",
        subject="MBA obfuscation, Z3 equivalence, DEX evidence, pipeline v2 scoring"
    )
    footer = make_footer(title, label)
    doc.build(story, onFirstPage=footer, onLaterPages=footer)


def cover():
    s = []
    s.append(Spacer(1, 0.6 * cm))
    s.append(P("MBA Test Drone APK", "ReportTitle"))
    s.append(P("Ground-Truth MBA Analysis, Z3 Verification, DEX Evidence, and Pipeline v2 Scoring", "ReportSubtitle"))
    s.append(divider())
    s.append(Spacer(1, 0.25 * cm))
    s.append(table([
        ["Analyzed artifact", "MBA_Test_Drone.apk"],
        ["APK SHA-256", APK_SHA],
        ["Report date", TODAY],
        ["Scope", "Existing APK only; no APK was rebuilt, created, or modified."],
    ], [4.2 * cm, 13.0 * cm], header=False))
    s.append(Spacer(1, 0.55 * cm))
    s.append(P("Bottom line", "H2x"))
    s.append(table([
        ["Ground-truth MBA methods", "4 of 18 methods with code (22.22%)"],
        ["Pipeline v2 obfuscation score", "3 (additive; not a weighted score)"],
        ["Pipeline total detections", "3 unique methods"],
        ["Pipeline detection rate", "3/18 = 16.67%"],
        ["MBA-specific recall", "2/4 = 50.00%"],
        ["MBA-specific precision", "2/2 = 100.00% (MBA findings only)"],
        ["All-flag precision", "2/3 = 66.67% (one CFF false positive)"],
    ], [6.0 * cm, 11.2 * cm], header=False))
    s.append(Spacer(1, 0.45 * cm))
    s.append(Paragraph(
        "The APK intentionally contains four MBA implementations of integer addition. "
        "All four were verified with Z3 as universally equal to <b>x + y</b>. "
        "The provided pipeline v2 matches the attached master report: score 3, MBA=2, "
        "CFF=1, detection rate 16.67%.",
        styles["QuoteBox"]
    ))
    s.append(PageBreak())
    return s


def detail_story():
    s = cover()

    s.append(P("1. Executive Summary", "H1x"))
    s.append(P(
        "This report records the ground truth for MBA obfuscation in the existing MBA Test Drone APK, "
        "verifies the compiled expressions against the original addition semantics using Z3, and compares "
        "the ground truth against the actual run of the supplied run_pipeline_FINAL_v2.py. "
        "The analysis is based on the APK, its compiled DEX files, Androguard/dexdump output, the Z3 "
        "equivalence proof, and the pipeline v2 detection/scoring stage. No APK rebuild was performed."
    ))
    s.append(table([
        ["Metric", "Result"],
        ["Methods with code in APK", "18"],
        ["Ground-truth MBA methods", "4"],
        ["Ground-truth MBA prevalence", "4/18 = 22.22%"],
        ["Pipeline MBA findings", "2"],
        ["Pipeline total unique detections", "3 (2 MBA + 1 CFF false positive)"],
        ["Pipeline detection rate", "3/18 = 16.67%"],
        ["MBA recall", "2/4 = 50.00%"],
        ["Pipeline obfuscation score", "3"],
        ["Z3 equivalence result", "All checked expressions are UNSAT (universally equivalent)"],
        ["APK modified during this analysis", "No"],
    ], [6.3 * cm, 10.9 * cm]))

    s.append(P("2. Scope and Integrity", "H1x"))
    s.append(table([
        ["Item", "Value"],
        ["APK", "MBA_Test_Drone.apk"],
        ["APK size", "16,505 bytes"],
        ["APK SHA-256", APK_SHA],
        ["DEX files", "classes.dex, classes2.dex"],
        ["classes.dex SHA-256", DEX1_SHA],
        ["classes2.dex SHA-256", DEX2_SHA],
        ["Native libraries", "None (no lib/ entries in the APK)"],
        ["Analysis method", "Static DEX analysis, Z3 bitvector proof, pipeline v2 detection stage"],
    ], [4.2 * cm, 13.0 * cm]))
    s.append(P(
        "The source-build directory and the previous validation report were left unchanged. "
        "Only temporary analysis output, extracted DEX files, and PDF reports were written."
    ))

    s.append(P("3. Ground Truth: MBA Methods", "H1x"))
    s.append(P(
        "Four methods contain MBA arithmetic. Each computes the same result as the clean baseline "
        "cleanAdd(II)I. The wrapper guardedAdd(IIZ)I and the test harness runAll(II)Ljava/lang/String; "
        "are not counted as MBA-containing methods."
    ))
    s.append(table([
        ["Method", "Role", "Ground-truth expression"],
        ["mbaAddBasic(II)I", "MBA", "(x ^ y) + 2 * (x & y)"],
        ["mbaComposed(II)I", "MBA", "Composed neutral-element expression with sZero=0, sOnes=-1"],
        ["mbaAddLiteralNeutral(II)I", "MBA", "Literal-neutral expression using 0 and -1"],
        ["mbaAddBranchGuarded(IIZ)I", "MBA", "Branch-guarded XOR/AND or OR/AND identities"],
    ], [5.2 * cm, 2.0 * cm, 10.0 * cm]))
    s.append(Spacer(1, 0.15 * cm))
    s.append(P("Excluded from the ground-truth MBA count", "H2x"))
    s.append(B("cleanAdd(II)I - clean baseline, plain x + y; not obfuscated."))
    s.append(B("guardedAdd(IIZ)I - dispatcher/wrapper that calls mbaAddBasic or mbaComposed; contains no MBA arithmetic."))
    s.append(B("runAll(II)Ljava/lang/String; - test harness that calls all methods and validates the result."))
    s.append(B("deriveZero(J)I and deriveOnes(J)I - supply runtime constants 0 and -1; not MBA expressions."))

    s.append(P("4. Obfuscation Techniques Present", "H1x"))
    s.append(table([
        ["Technique", "Where present"],
        ["(x ^ y) + 2 * (x & y) == x + y", "mbaAddBasic; mbaAddBranchGuarded true branch"],
        ["(x | y) + (x & y) == x + y", "mbaAddBranchGuarded false branch"],
        ["XOR-zero neutralization: x ^ 0", "mbaAddLiteralNeutral; mbaComposed"],
        ["OR-zero neutralization: x | 0", "mbaAddLiteralNeutral; mbaComposed"],
        ["AND-all-ones neutralization: x & -1", "mbaAddLiteralNeutral; mbaComposed"],
        ["Add-zero: x + 0", "mbaAddLiteralNeutral"],
        ["Subtract-zero: x - 0", "mbaComposed"],
        ["Double bitwise NOT: ~~x", "mbaAddLiteralNeutral; mbaComposed"],
        ["Zero-distance shifts: << 0, >> 0, >>> 0", "mbaComposed"],
        ["Runtime-derived zero/all-ones constants", "mbaComposed via sZero and sOnes"],
        ["Branch-guarded equivalent identities", "mbaAddBranchGuarded"],
    ], [7.2 * cm, 10.0 * cm]))
    s.append(P(
        "No real opaque predicates, string encryption, control-flow flattening, or native .so "
        "obfuscation were found. The pipeline CFF finding on runAll is a false positive caused by "
        "normal harness branching, not control-flow flattening."
    ))

    s.append(P("5. Exact Expressions Verified", "H1x"))
    s.append(P("mbaAddBasic(II)I", "H2x"))
    s.append(code([
        "return (x ^ y) + ((x & y) * 2);",
    ]))
    s.append(P("mbaComposed(II)I", "H2x"))
    s.append(code([
        "v0 = sZero = 0;  v1 = sOnes = -1;",
        "v2 = (x ^ v0) | v0;",
        "v3 = (y | v0) ^ v0;",
        "v4 = (v2 & v3) & v1;",
        "v5 = (v4 << 1) + (v2 ^ v3);",
        "v6 = ((v5 ^ v0) | v0) & v1;",
        "v7 = (v6 << v0) >> v0;",
        "v8 = v7 >> v0;",
        "return ~(~(v8 - v0));",
    ]))
    s.append(P("mbaAddLiteralNeutral(II)I", "H2x"))
    s.append(code([
        "v0 = (x ^ 0) | 0;",
        "v1 = (y | 0) ^ 0;",
        "return ~(~((((v0 ^ v1) + (((v0 & v1) & -1) * 2)) ^ 0) | 0) & -1)) + 0;",
    ]))
    s.append(P("mbaAddBranchGuarded(IIZ)I", "H2x"))
    s.append(code([
        "if (!flag) return (x | y) + (x & y);",
        "else       return (x ^ y) + ((x & y) * 2);",
    ]))
    s.append(P(
        "All arithmetic is 32-bit two's-complement integer arithmetic, matching Dalvik int semantics "
        "and the Z3 BitVec(32) model."
    ))

    s.append(KeepTogether([
        P("6. Z3 Equivalence Verification", "H1x"),
        P(
            "Z3 was used to check whether any 32-bit input pair (and branch flag where applicable) can make "
            "the obfuscated expression differ from x + y. Every query returned UNSAT, which means no "
            "counterexample exists and the expressions are universally equivalent to x + y."
        ),
        table([
            ["Check", "Obfuscated expression / branch", "Original", "Z3"],
            ["mbaAddBasic", "(x ^ y) + 2*(x & y)", "x + y", "unsat"],
            ["mbaComposed", "Composed expression with sZero=0, sOnes=-1", "x + y", "unsat"],
            ["mbaAddLiteralNeutral", "Literal-neutral expression using 0 and -1", "x + y", "unsat"],
            ["mbaAddBranchGuarded (false)", "(x | y) + (x & y)", "x + y", "unsat"],
            ["mbaAddBranchGuarded (true)", "(x ^ y) + 2*(x & y)", "x + y", "unsat"],
            ["mbaAddBranchGuarded (whole)", "If(flag, xor-form, or-form)", "x + y", "unsat"],
            ["guardedAdd wrapper", "If(flag, mbaComposed, mbaAddBasic)", "x + y", "unsat"],
        ], [4.4 * cm, 7.5 * cm, 2.1 * cm, 2.2 * cm])
    ]))
    s.append(P(
        "The guardedAdd result is compositional: the wrapper contains no MBA arithmetic itself, "
        "but both callees are equivalent to x + y."
    ))
    s.append(P("Why the constants are genuine", "H2x"))
    s.append(code([
        "deriveZero(long p)  -> (int)(0 & p) = 0",
        "deriveOnes(long p)  -> ~deriveZero(p) = -1",
        "<clinit> stores sZero = deriveZero(System.nanoTime() ^ (Process.myPid() << 32))",
        "         and   sOnes = deriveOnes(...)",
    ]))
    s.append(P(
        "Thus at runtime mbaComposed uses zero for v0 and all-ones (-1) for v1, exactly as proved."
    ))

    s.append(P("7. Compiled-DEX Confirmation", "H1x"))
    s.append(P(
        "The analysis was performed against the compiled APK, not just source files. The APK contains "
        "two DEX files. All MbaTestDrone code is in classes2.dex; classes.dex contains only generated "
        "R classes and has zero MbaTestDrone references. This means a scanner that only inspects the "
        "first DEX can miss all MBA code in this APK."
    ))
    s.append(table([
        ["DEX", "Size", "SHA-256", "MbaTestDrone references"],
        ["classes.dex", "1,836 bytes", DEX1_SHA, "0"],
        ["classes2.dex", "4,776 bytes", DEX2_SHA, "45"],
    ], [2.4 * cm, 2.1 * cm, 9.3 * cm, 3.4 * cm]))
    s.append(Spacer(1, 0.12 * cm))
    s.append(P(
        "dexdump -d was run against both files. The MBA methods and their arithmetic opcodes were "
        "confirmed directly in classes2.dex."
    ))
    s.append(table([
        ["Method", "Instructions", "Key Dalvik opcodes"],
        ["mbaAddBasic", "5", "xor-int, and-int, mul-int/lit8, add-int/2addr"],
        ["mbaComposed", "21", "sget, xor-int, or-int, and-int, shl-int, shr-int, ushr-int, sub-int, not-int"],
        ["mbaAddLiteralNeutral", "16", "xor-int, xor-int/lit8, or-int/lit8, and-int/lit8, mul-int/lit8, add-int, not-int"],
        ["mbaAddBranchGuarded", "10", "if-eqz, xor-int, or-int, and-int, mul-int/lit8, add-int/2addr"],
    ], [4.4 * cm, 2.1 * cm, 10.7 * cm]))

    s.append(P("8. Actual Pipeline v2 Score", "H1x"))
    s.append(P(
        "The final APK score in run_pipeline_FINAL_v2.py is additive, not weighted. "
        "There is no severity-weighted final score in v2. The formula is:"
    ))
    s.append(code([
        "score = opaque_count + mba_count + string_count + cff_count + novel_native_count",
    ]))
    s.append(table([
        ["Component", "Count", "Notes"],
        ["opaque_count", "0", "No opaque-predicate findings"],
        ["mba_count", "2", "mbaAddBranchGuarded, mbaAddLiteralNeutral"],
        ["string_count", "0", "No string-obfuscation findings"],
        ["cff_count", "1", "runAll; false positive, normal harness branching"],
        ["novel_native_count", "0", "No native libraries"],
        ["Final score", "3", "Additive count"],
    ], [4.2 * cm, 2.0 * cm, 11.0 * cm]))

    s.append(P("9. Detection Results and Gaps", "H1x"))
    s.append(table([
        ["Metric", "Value"],
        ["Methods scanned", "18"],
        ["Methods selected for deep analysis", "4"],
        ["Unique methods flagged", "3"],
        ["Pipeline MBA findings", "2"],
        ["Pipeline CFF findings", "1"],
        ["Ground-truth MBA methods", "4"],
        ["MBA recall", "2/4 = 50.00%"],
        ["MBA precision", "2/2 = 100.00%"],
        ["All-flag precision", "2/3 = 66.67%"],
        ["Pipeline detection rate", "3/18 = 16.67%"],
        ["Pipeline score", "3"],
    ], [7.2 * cm, 10.0 * cm]))
    s.append(P("Detected correctly", "H2x"))
    s.append(B("mbaAddBranchGuarded - detected by the OR/AND pattern; true MBA."))
    s.append(B("mbaAddLiteralNeutral - detected by the XOR-zero neutralization pattern; true MBA."))
    s.append(P("False positive", "H2x"))
    s.append(B("runAll - flagged as CFF by a heuristic, but it is the normal test harness and is not control-flow flattened."))
    s.append(P("Missed", "H2x"))
    s.append(B("mbaAddBasic - screening score 1, below the threshold of 4, so it was never deep-analyzed."))
    s.append(B("mbaComposed - selected with score 4, but not matched by the source pattern; bytecode fallback is skipped when source is available."))
    s.append(P(
        "The attached master_report.html matches this run: 18 scanned, 4 selected, MBA=2, CFF=1, "
        "opaque=0, strings=0, novel=0, score=3, detection rate 16.67%."
    ))

    s.append(P("10. Conclusion", "H1x"))
    s.append(B("The APK contains four ground-truth MBA methods, all implementing x + y."))
    s.append(B("All four expressions were proved equivalent to x + y with Z3 using 32-bit bitvectors."))
    s.append(B("The compiled MBA code is in classes2.dex; classes.dex contains no MbaTestDrone code."))
    s.append(B("run_pipeline_FINAL_v2.py scores the APK 3 and reports a 16.67% detection rate."))
    s.append(B("The pipeline detects 2 of 4 MBA methods (50% MBA recall) and adds one CFF false positive on runAll."))
    s.append(B("The final v2 score is additive, not weighted: 0 opaque + 2 MBA + 0 strings + 1 CFF + 0 novel = 3."))
    s.append(B("No APK was created or modified during this analysis."))

    s.append(PageBreak())
    s.append(P("Appendix A. Artifact Paths", "H1x"))
    s.append(table([
        ["Artifact", "Path"],
        ["APK", r"C:\Users\manish saini\Desktop\APK\MBA_Test_Drone.apk"],
        ["Pipeline v2", r"C:\Users\manish saini\Desktop\APK\run_pipeline_FINAL_v2.py"],
        ["Attached master report", r"C:\Users\manish saini\Desktop\APK\master_report.html"],
        ["Z3 proof script", r"C:\Users\manish saini\Desktop\APK\.tmp\z3_mba_truth.py"],
        ["Androguard truth JSON", r"C:\Users\manish saini\Desktop\APK\.tmp\apk_truth.json"],
        ["DEX dump", r"C:\Users\manish saini\Desktop\APK\.tmp\truth_dex\classes2.dump"],
        ["Pipeline summary", r"C:\Users\manish saini\Desktop\APK\.tmp\pipeline_v2_run\pipeline_v2_summary.json"],
        ["Screening scores", r"C:\Users\manish saini\Desktop\APK\.tmp\screening_scores.json"],
    ], [4.3 * cm, 12.9 * cm]))
    s.append(P("Appendix B. Pipeline v2 Screening Detail", "H1x"))
    s.append(table([
        ["Method", "Score", "Selected", "Reason"],
        ["mbaAddBranchGuarded", "9", "Yes", "Source pattern match + MBA density + XOR"],
        ["mbaAddLiteralNeutral", "9", "Yes", "Source pattern match + MBA density + XOR"],
        ["runAll", "7", "Yes", "CFF/control-flow heuristic; later false positive"],
        ["mbaComposed", "4", "Yes", "MBA density + XOR; no source pattern match"],
        ["mbaAddBasic", "1", "No", "Below threshold 4; source pattern did not match"],
    ], [4.3 * cm, 1.5 * cm, 1.8 * cm, 9.6 * cm]))
    s.append(P(
        "Threshold = 4. The four selected methods were mbaAddBranchGuarded, mbaAddLiteralNeutral, "
        "mbaComposed, and runAll."
    ))

    return s


def summary_story():
    s = []
    s.append(Spacer(1, 0.25 * cm))
    s.append(P("MBA Test Drone APK", "ReportTitle"))
    s.append(P("Executive Summary - Ground Truth, Z3 Verification, and Pipeline v2 Result", "ReportSubtitle"))
    s.append(divider())
    s.append(table([
        ["Analyzed artifact", "MBA_Test_Drone.apk"],
        ["APK SHA-256", APK_SHA],
        ["Report date", TODAY],
        ["Constraint", "Existing APK only; no rebuild, no new APK, no APK modification."],
    ], [4.2 * cm, 13.0 * cm], header=False))
    s.append(Spacer(1, 0.35 * cm))
    s.append(P("Result at a Glance", "H1x"))
    s.append(table([
        ["Metric", "Result"],
        ["Ground-truth MBA methods", "4 of 18 (22.22%)"],
        ["MBA techniques", "XOR/AND, OR/AND, literal neutralization, runtime constants, branch-guarded identities"],
        ["Z3 verification", "All expressions UNSAT vs x + y"],
        ["Pipeline MBA findings", "2"],
        ["Pipeline total unique detections", "3"],
        ["MBA recall", "2/4 = 50.00%"],
        ["Pipeline detection rate", "3/18 = 16.67%"],
        ["Pipeline obfuscation score", "3"],
        ["Master report match", "Yes: score 3, detection 16.67%"],
    ], [6.1 * cm, 11.1 * cm]))
    s.append(P("Ground-Truth MBA Methods", "H1x"))
    s.append(table([
        ["Class and method", "Technique"],
        ["com.research.mbatest.MbaTestDrone.mbaAddBasic(II)I", "XOR/AND addition identity"],
        ["com.research.mbatest.MbaTestDrone.mbaComposed(II)I", "Composed neutralization with sZero/sOnes"],
        ["com.research.mbatest.MbaTestDrone.mbaAddLiteralNeutral(II)I", "Literal zero/all-ones neutralization"],
        ["com.research.mbatest.MbaTestDrone.mbaAddBranchGuarded(IIZ)I", "Branch-guarded XOR/AND and OR/AND"],
    ], [10.4 * cm, 6.8 * cm]))
    s.append(P(
        "guardedAdd is only a dispatcher; runAll is the test harness; cleanAdd is the clean baseline. "
        "None of those three counts as an MBA-containing method."
    ))
    s.append(P("Z3 Verification", "H1x"))
    s.append(table([
        ["Expression", "Original", "Z3"],
        ["mbaAddBasic", "x + y", "unsat"],
        ["mbaComposed", "x + y", "unsat"],
        ["mbaAddLiteralNeutral", "x + y", "unsat"],
        ["mbaAddBranchGuarded (both branches)", "x + y", "unsat"],
        ["guardedAdd wrapper", "x + y", "unsat"],
    ], [7.2 * cm, 5.0 * cm, 5.0 * cm]))
    s.append(P(
        "UNSAT means no 32-bit counterexample exists. The obfuscated methods are universally equivalent "
        "to the original x + y."
    ))
    s.append(PageBreak())
    s.append(P("Pipeline v2 Score and Detection", "H1x"))
    s.append(P("The v2 final score is additive, not weighted:"))
    s.append(code([
        "score = opaque + mba + strings + cff + novel_native",
        "      = 0 + 2 + 0 + 1 + 0",
        "      = 3",
    ]))
    s.append(table([
        ["Finding type", "Count", "Method(s)"],
        ["MBA", "2", "mbaAddBranchGuarded, mbaAddLiteralNeutral"],
        ["CFF", "1", "runAll (false positive)"],
        ["Opaque", "0", "-"],
        ["Strings", "0", "-"],
        ["Novel native", "0", "-"],
    ], [4.2 * cm, 2.0 * cm, 11.0 * cm]))
    s.append(P("Detection Summary", "H1x"))
    s.append(table([
        ["Metric", "Value"],
        ["Methods scanned", "18"],
        ["Methods selected for deep analysis", "4"],
        ["Unique methods flagged", "3"],
        ["Pipeline MBA detection count", "2"],
        ["Ground-truth MBA count", "4"],
        ["MBA recall", "2/4 = 50.00%"],
        ["Pipeline detection rate", "3/18 = 16.67%"],
        ["Pipeline score", "3"],
    ], [7.1 * cm, 10.1 * cm]))
    s.append(P("What the Pipeline Missed", "H1x"))
    s.append(B("mbaAddBasic - screening score 1, below threshold 4; never selected."))
    s.append(B("mbaComposed - selected with score 4, but source pattern did not match and bytecode fallback was skipped."))
    s.append(P("False Positive", "H1x"))
    s.append(B("runAll - flagged as CFF, but it is normal test-harness branching, not control-flow flattening."))
    s.append(P("Compiled-DEX Confirmation", "H1x"))
    s.append(table([
        ["DEX", "MbaTestDrone references", "Finding"],
        ["classes.dex", "0", "R classes only; no MBA code"],
        ["classes2.dex", "45", "All MBA methods and opcodes present"],
    ], [3.2 * cm, 5.5 * cm, 8.5 * cm]))
    s.append(P(
        "The MBA code is not in the first DEX. Scanners that inspect only classes.dex can miss all MBA "
        "methods in this APK."
    ))
    s.append(P("Conclusion", "H1x"))
    s.append(P(
        "Ground truth is four MBA methods. The provided v2 pipeline scores the APK 3, detects 2 of the 4 "
        "MBA methods, adds one CFF false positive, and reports 16.67% overall detection. The result matches "
        "the attached master_report.html. No APK was rebuilt or modified."
    ))
    return s


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    build(DETAIL, detail_story(), "MBA Test Drone APK - Obfuscation Analysis Report",
          "MBA Test Drone APK - Obfuscation Analysis Report")
    build(SUMMARY, summary_story(), "MBA Test Drone APK - Executive Summary",
          "MBA Test Drone APK - Executive Summary")
    print(str(DETAIL))
    print(str(SUMMARY))
