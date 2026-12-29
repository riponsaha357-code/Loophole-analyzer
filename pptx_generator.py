"""
Custom PPTX Generator matching the user's executive presentation design.
Generates a polished widescreen (16:9) presentation with cards, metrics, and structured columns.
"""

from io import BytesIO
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE


def generate_presentation_pptx(report: dict | None = None) -> bytes:
    """Generate the customized executive PowerPoint presentation matching the design mockup."""
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    # Target metadata
    url = (report or {}).get("url", "https://example.com")
    summary = (report or {}).get("summary", {"High": 0, "Medium": 1, "Low": 0, "Info": 10})
    sec_score = (report or {}).get("security_score") or {}
    score_val = sec_score.get("score", 92)
    risk_level = sec_score.get("risk_level", "Low Risk")
    verdict = "GRADE A (SECURE)" if score_val >= 85 else ("GRADE B (MODERATE)" if score_val >= 60 else "GRADE C (HIGH RISK)")

    # Color palette matching design
    BG_COLOR = RGBColor(248, 250, 252)       # Light slate
    CARD_BG = RGBColor(255, 255, 255)        # Clean white
    CARD_BORDER = RGBColor(226, 232, 240)    # Soft grey border
    PRIMARY_TEXT = RGBColor(15, 23, 42)      # Deep slate 900
    MUTED_TEXT = RGBColor(100, 116, 139)     # Slate 500
    BLUE_ACCENT = RGBColor(14, 165, 233)     # Vibrant Sky blue
    GREEN_ACCENT = RGBColor(16, 185, 129)    # Emerald green
    PURPLE_ACCENT = RGBColor(139, 92, 246)   # Purple accent

    def add_card(slide, left, top, width, height, bg_color=CARD_BG, border_color=CARD_BORDER):
        shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
        shape.fill.solid()
        shape.fill.fore_color.rgb = bg_color
        shape.line.color.rgb = border_color
        shape.line.width = Pt(1)
        return shape

    def set_slide_background(slide, color=BG_COLOR):
        bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), prs.slide_width, prs.slide_height)
        bg.fill.solid()
        bg.fill.fore_color.rgb = color
        bg.line.fill.background()

    # =========================================================================
    # SLIDE 1: Executive Dashboard (Exact Layout from User Image)
    # =========================================================================
    slide1 = prs.slides.add_slide(blank_layout)
    set_slide_background(slide1, BG_COLOR)

    # 1. Header Area: Shield Emblem
    shield_icon = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(0.45), Inches(0.48), Inches(0.48))
    shield_icon.fill.solid()
    shield_icon.fill.fore_color.rgb = BLUE_ACCENT
    shield_icon.line.fill.background()

    s_tb = slide1.shapes.add_textbox(Inches(0.8), Inches(0.45), Inches(0.48), Inches(0.48))
    s_tf = s_tb.text_frame
    s_tf.margin_left = s_tf.margin_top = s_tf.margin_right = s_tf.margin_bottom = 0
    s_p = s_tf.paragraphs[0]
    s_p.alignment = PP_ALIGN.CENTER
    s_p.text = "🛡"
    s_p.font.size = Pt(18)

    # Title & Subtitle text
    header_box = slide1.shapes.add_textbox(Inches(1.4), Inches(0.38), Inches(7.5), Inches(0.9))
    htf = header_box.text_frame
    htf.word_wrap = True
    htf.margin_left = htf.margin_top = htf.margin_right = htf.margin_bottom = 0
    hp1 = htf.paragraphs[0]
    hp1.text = "Website Security Loophole Analyzer"
    hp1.font.size = Pt(22)
    hp1.font.bold = True
    hp1.font.color.rgb = PRIMARY_TEXT

    hp2 = htf.add_paragraph()
    hp2.text = f"Automated Passive Configuration Auditing, Vulnerability Assessment & Quantitative Security Health Scoring"
    hp2.font.size = Pt(10)
    hp2.font.color.rgb = MUTED_TEXT

    # Header right meta pills
    badge_box = slide1.shapes.add_textbox(Inches(9.2), Inches(0.38), Inches(3.3), Inches(0.9))
    btf = badge_box.text_frame
    btf.word_wrap = True
    btf.margin_left = btf.margin_top = btf.margin_right = btf.margin_bottom = 0
    bp1 = btf.paragraphs[0]
    bp1.alignment = PP_ALIGN.RIGHT
    bp1.text = "CYBERSECURITY ENGINEERING"
    bp1.font.size = Pt(9)
    bp1.font.bold = True
    bp1.font.color.rgb = BLUE_ACCENT

    bp2 = btf.add_paragraph()
    bp2.alignment = PP_ALIGN.RIGHT
    bp2.text = "Zabingo Softwares Project Review"
    bp2.font.size = Pt(10)
    bp2.font.bold = True
    bp2.font.color.rgb = PRIMARY_TEXT

    bp3 = btf.add_paragraph()
    bp3.alignment = PP_ALIGN.RIGHT
    bp3.text = "MySQL • Multi-Threaded • Read-Only"
    bp3.font.size = Pt(8.5)
    bp3.font.color.rgb = MUTED_TEXT

    # -------------------------------------------------------------------------
    # Row 1 - Left: SYSTEM OVERVIEW (Cards)
    # -------------------------------------------------------------------------
    add_card(slide1, Inches(0.8), Inches(1.45), Inches(5.6), Inches(2.55))
    so_header = slide1.shapes.add_textbox(Inches(1.05), Inches(1.55), Inches(5.1), Inches(0.5))
    sotf = so_header.text_frame
    sp1 = sotf.paragraphs[0]
    sp1.text = "SYSTEM OVERVIEW"
    sp1.font.size = Pt(8.5)
    sp1.font.bold = True
    sp1.font.color.rgb = BLUE_ACCENT
    sp2 = sotf.add_paragraph()
    sp2.text = "High-Performance Defensive Architecture"
    sp2.font.size = Pt(13)
    sp2.font.bold = True
    sp2.font.color.rgb = PRIMARY_TEXT

    items_sys = [
        ("Strict SSRF Defense", "Pre-flight IP validation blocks loopback, RFC1918 private subnets, and cloud metadata endpoints prior to DNS resolution.", RGBColor(224, 242, 254), "🔒", BLUE_ACCENT),
        ("Concurrent Execution", "Python ThreadPoolExecutor parallelizes all security modules with shared connection pooling for sub-3-second scan cycles.", RGBColor(220, 252, 231), "⚡", GREEN_ACCENT),
        ("MySQL Persistence", "Structured relational database storage for scan logs, historical tracking, and multi-format report exports (PDF, HTML, CSV).", RGBColor(243, 232, 255), "🗄", PURPLE_ACCENT),
    ]

    for idx, (head, desc, icon_bg, icon_symbol, icon_fg) in enumerate(items_sys):
        top_offset = Inches(2.2 + (idx * 0.58))
        icon_box = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(1.05), top_offset, Inches(0.36), Inches(0.36))
        icon_box.fill.solid()
        icon_box.fill.fore_color.rgb = icon_bg
        icon_box.line.fill.background()

        itb = slide1.shapes.add_textbox(Inches(1.05), top_offset + Inches(0.02), Inches(0.36), Inches(0.36))
        itf = itb.text_frame
        itf.margin_left = itf.margin_top = itf.margin_right = itf.margin_bottom = 0
        ip = itf.paragraphs[0]
        ip.alignment = PP_ALIGN.CENTER
        ip.text = icon_symbol
        ip.font.size = Pt(12)

        text_item = slide1.shapes.add_textbox(Inches(1.5), top_offset - Inches(0.06), Inches(4.7), Inches(0.55))
        titf = text_item.text_frame
        titf.word_wrap = True
        titf.margin_left = titf.margin_top = titf.margin_right = titf.margin_bottom = 0
        tp1 = titf.paragraphs[0]
        tp1.text = head
        tp1.font.size = Pt(10)
        tp1.font.bold = True
        tp1.font.color.rgb = PRIMARY_TEXT
        tp2 = titf.add_paragraph()
        tp2.text = desc
        tp2.font.size = Pt(7.8)
        tp2.font.color.rgb = MUTED_TEXT

    # -------------------------------------------------------------------------
    # Row 1 - Right: SCAN MODULES (6 Inspection Checks Grid)
    # -------------------------------------------------------------------------
    add_card(slide1, Inches(6.65), Inches(1.45), Inches(5.85), Inches(2.55))
    sm_header = slide1.shapes.add_textbox(Inches(6.9), Inches(1.55), Inches(5.35), Inches(0.5))
    smtf = sm_header.text_frame
    smp1 = smtf.paragraphs[0]
    smp1.text = "SCAN MODULES"
    smp1.font.size = Pt(8.5)
    smp1.font.bold = True
    smp1.font.color.rgb = BLUE_ACCENT
    smp2 = smtf.add_paragraph()
    smp2.text = "Comprehensive Inspection Engine"
    smp2.font.size = Pt(13)
    smp2.font.bold = True
    smp2.font.color.rgb = PRIMARY_TEXT

    modules = [
        ("HTTPS & SSL/TLS Audit", "Transport layer verification and SSL expiry threshold monitoring.", Inches(6.9), Inches(2.2)),
        ("JS Injection & XSS Checks", "Detects inline script risks and missing CSP execution protections.", Inches(9.8), Inches(2.2)),
        ("URL Masking & Redirect Analysis", "Unmasks shortener links and verifies multi-hop redirect chains safely.", Inches(6.9), Inches(2.8)),
        ("Image & Media Payload Detection", "Inspects image/sticker parameters for malicious link embeds.", Inches(9.8), Inches(2.8)),
        ("Security Header Verification", "Evaluates HSTS, CSP, X-Frame-Options, and Referrer-Policy headers.", Inches(6.9), Inches(3.4)),
        ("Cookie Security & Exposure", "Validates Secure, HttpOnly, SameSite flags, and sensitive file exposures.", Inches(9.8), Inches(3.4)),
    ]

    for m_head, m_desc, m_left, m_top in modules:
        dot = slide1.shapes.add_shape(MSO_SHAPE.OVAL, m_left, m_top + Inches(0.04), Inches(0.1), Inches(0.1))
        dot.fill.solid()
        dot.fill.fore_color.rgb = BLUE_ACCENT
        dot.line.fill.background()

        mtb = slide1.shapes.add_textbox(m_left + Inches(0.18), m_top - Inches(0.03), Inches(2.6), Inches(0.5))
        m_tf = mtb.text_frame
        m_tf.word_wrap = True
        m_tf.margin_left = m_tf.margin_top = m_tf.margin_right = m_tf.margin_bottom = 0
        mp1 = m_tf.paragraphs[0]
        mp1.text = m_head
        mp1.font.size = Pt(9.5)
        mp1.font.bold = True
        mp1.font.color.rgb = PRIMARY_TEXT
        mp2 = m_tf.add_paragraph()
        mp2.text = m_desc
        mp2.font.size = Pt(7.5)
        mp2.font.color.rgb = MUTED_TEXT

    # -------------------------------------------------------------------------
    # Row 2 - Left: REPORTING & SCORING (Score Circle Badge)
    # -------------------------------------------------------------------------
    add_card(slide1, Inches(0.8), Inches(4.2), Inches(5.6), Inches(2.65))
    rs_header = slide1.shapes.add_textbox(Inches(1.05), Inches(4.3), Inches(5.1), Inches(0.45))
    rstf = rs_header.text_frame
    rp1 = rstf.paragraphs[0]
    rp1.text = "REPORTING & SCORING"
    rp1.font.size = Pt(8.5)
    rp1.font.bold = True
    rp1.font.color.rgb = BLUE_ACCENT
    rp2 = rstf.add_paragraph()
    rp2.text = "Quantitative Security Health Score (0–100)"
    rp2.font.size = Pt(13)
    rp2.font.bold = True
    rp2.font.color.rgb = PRIMARY_TEXT

    # Score Big Circle Badge matching design image
    score_circle = slide1.shapes.add_shape(MSO_SHAPE.OVAL, Inches(1.15), Inches(5.0), Inches(1.25), Inches(1.25))
    score_circle.fill.solid()
    score_circle.fill.fore_color.rgb = RGBColor(240, 253, 244)
    score_circle.line.color.rgb = GREEN_ACCENT
    score_circle.line.width = Pt(2)

    sc_tb = slide1.shapes.add_textbox(Inches(1.15), Inches(5.18), Inches(1.25), Inches(0.9))
    sctf = sc_tb.text_frame
    sctf.margin_left = sctf.margin_top = sctf.margin_right = sctf.margin_bottom = 0
    sc_p = sctf.paragraphs[0]
    sc_p.alignment = PP_ALIGN.CENTER
    sc_p.text = str(score_val)
    sc_p.font.size = Pt(24)
    sc_p.font.bold = True
    sc_p.font.color.rgb = GREEN_ACCENT
    sc_sub = sctf.add_paragraph()
    sc_sub.alignment = PP_ALIGN.CENTER
    sc_sub.text = "Health Index"
    sc_sub.font.size = Pt(7.5)
    sc_sub.font.color.rgb = MUTED_TEXT

    # Scoring descriptions beside circle
    sc_text = slide1.shapes.add_textbox(Inches(2.55), Inches(4.9), Inches(3.7), Inches(1.6))
    sttf = sc_text.text_frame
    sttf.word_wrap = True
    sttf.margin_left = sttf.margin_top = sttf.margin_right = sttf.margin_bottom = 0

    sp_title = sttf.paragraphs[0]
    sp_title.text = verdict
    sp_title.font.size = Pt(11)
    sp_title.font.bold = True
    sp_title.font.color.rgb = GREEN_ACCENT

    score_points = [
        "Weighted Deductive Scoring Algorithm: Calculates health score based on finding severity (High: -25, Medium: -10, Low: -5).",
        "Integrated PDF Report Badge: Displays overall score, severity summary, and remediation steps directly in generated PDF reports.",
        "Actionable Remediation Code: Provides explicit Apache (.htaccess) and Nginx configuration snippets for immediate fixing.",
    ]
    for p in score_points:
        p_par = sttf.add_paragraph()
        p_par.text = "• " + p
        p_par.font.size = Pt(7.8)
        p_par.font.color.rgb = MUTED_TEXT
        p_par.space_before = Pt(3)

    # -------------------------------------------------------------------------
    # Row 2 - Right: VERIFICATION (Metrics & Checkmark)
    # -------------------------------------------------------------------------
    add_card(slide1, Inches(6.65), Inches(4.2), Inches(5.85), Inches(2.65))
    v_header = slide1.shapes.add_textbox(Inches(6.9), Inches(4.3), Inches(5.35), Inches(0.45))
    vtf = v_header.text_frame
    vp1 = vtf.paragraphs[0]
    vp1.text = "VERIFICATION"
    vp1.font.size = Pt(8.5)
    vp1.font.bold = True
    vp1.font.color.rgb = BLUE_ACCENT
    vp2 = vtf.add_paragraph()
    vp2.text = "Testing & Quality Assurance"
    vp2.font.size = Pt(13)
    vp2.font.bold = True
    vp2.font.color.rgb = PRIMARY_TEXT

    # 3 Stat cards matching design
    stats = [
        ("100%", "Unit Test Pass Rate", "Verified with Python unittest suite (`test_scanner.py`)."),
        ("<3s", "Average Scan Speed", "Achieved through multi-threaded HTTP request pooling."),
        ("3", "Export Formats", "Downloadable security assessments in PDF, HTML, and CSV."),
    ]

    for s_idx, (num, label, s_desc) in enumerate(stats):
        s_left = Inches(6.9 + (s_idx * 1.85))
        stat_box = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, s_left, Inches(4.9), Inches(1.7), Inches(0.95))
        stat_box.fill.solid()
        stat_box.fill.fore_color.rgb = RGBColor(241, 245, 249)
        stat_box.line.color.rgb = CARD_BORDER

        stb = slide1.shapes.add_textbox(s_left, Inches(4.96), Inches(1.7), Inches(0.8))
        stb_tf = stb.text_frame
        stb_tf.margin_left = stb_tf.margin_top = stb_tf.margin_right = stb_tf.margin_bottom = 0
        stp1 = stb_tf.paragraphs[0]
        stp1.alignment = PP_ALIGN.CENTER
        stp1.text = num
        stp1.font.size = Pt(18)
        stp1.font.bold = True
        stp1.font.color.rgb = PRIMARY_TEXT
        stp2 = stb_tf.add_paragraph()
        stp2.alignment = PP_ALIGN.CENTER
        stp2.text = label
        stp2.font.size = Pt(7.5)
        stp2.font.bold = True
        stp2.font.color.rgb = BLUE_ACCENT

    # Footer verification ribbon with blue checkmark
    ribbon = slide1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(6.9), Inches(6.0), Inches(5.35), Inches(0.65))
    ribbon.fill.solid()
    ribbon.fill.fore_color.rgb = RGBColor(240, 249, 255)
    ribbon.line.color.rgb = RGBColor(186, 230, 253)

    check_circle = slide1.shapes.add_shape(MSO_SHAPE.OVAL, Inches(7.05), Inches(6.12), Inches(0.4), Inches(0.4))
    check_circle.fill.solid()
    check_circle.fill.fore_color.rgb = RGBColor(224, 242, 254)
    check_circle.line.fill.background()

    chk_tb = slide1.shapes.add_textbox(Inches(7.05), Inches(6.12), Inches(0.4), Inches(0.4))
    chk_tf = chk_tb.text_frame
    chk_tf.margin_left = chk_tf.margin_top = chk_tf.margin_right = chk_tf.margin_bottom = 0
    chk_p = chk_tf.paragraphs[0]
    chk_p.alignment = PP_ALIGN.CENTER
    chk_p.text = "✓"
    chk_p.font.size = Pt(16)
    chk_p.font.bold = True
    chk_p.font.color.rgb = BLUE_ACCENT

    ribbon_tb = slide1.shapes.add_textbox(Inches(7.55), Inches(6.08), Inches(4.5), Inches(0.5))
    rtf = ribbon_tb.text_frame
    rtf.word_wrap = True
    rtf.margin_left = rtf.margin_top = rtf.margin_right = rtf.margin_bottom = 0
    rp1 = rtf.paragraphs[0]
    rp1.text = "Ready for Final Demonstration"
    rp1.font.size = Pt(9.5)
    rp1.font.bold = True
    rp1.font.color.rgb = PRIMARY_TEXT
    rp2 = rtf.add_paragraph()
    rp2.text = "The Website Security Loophole Analyzer is fully optimized, verified, and ready for submission to Zabingo Softwares. Thank You!"
    rp2.font.size = Pt(7.3)
    rp2.font.color.rgb = MUTED_TEXT

    # =========================================================================
    # SLIDE 2+: Detailed Findings & Remediation (Paginated for Scanned URL)
    # =========================================================================
    findings = (report or {}).get("findings", [])
    if not findings:
        findings = [
            {"check_name": "HTTPS Availability", "status": "Pass", "severity": "Info", "evidence": "HTTPS responded with status 200.", "remediation": "Maintain strict TLS configuration."},
            {"check_name": "Security Headers", "status": "Fail", "severity": "Medium", "evidence": "Missing Content-Security-Policy & Strict-Transport-Security.", "remediation": "Add CSP and HSTS headers in web server config."},
            {"check_name": "JS Injection & XSS", "status": "Fail", "severity": "Medium", "evidence": "Inline scripts detected without CSP nonce.", "remediation": "Implement CSP with strict nonces."},
            {"check_name": "URL Masking", "status": "Pass", "severity": "Info", "evidence": "Direct canonical host resolution confirmed.", "remediation": "No action needed."},
        ]

    chunk_size = 4
    finding_chunks = [findings[i:i + chunk_size] for i in range(0, min(len(findings), 16), chunk_size)]
    if not finding_chunks:
        finding_chunks = [findings[:4]]

    for page_idx, chunk in enumerate(finding_chunks):
        findings_slide = prs.slides.add_slide(blank_layout)
        set_slide_background(findings_slide, BG_COLOR)

        h2_box = findings_slide.shapes.add_textbox(Inches(0.8), Inches(0.45), Inches(11.7), Inches(0.8))
        h2_tf = h2_box.text_frame
        h2_p1 = h2_tf.paragraphs[0]
        h2_p1.text = f"Security Inspection Findings ({page_idx + 1}/{len(finding_chunks)})" if len(finding_chunks) > 1 else "Comprehensive Security Inspection Findings"
        h2_p1.font.size = Pt(22)
        h2_p1.font.bold = True
        h2_p1.font.color.rgb = PRIMARY_TEXT

        h2_p2 = h2_tf.add_paragraph()
        h2_p2.text = f"Audit Target: {url} | Overall Score: {score_val}/100 ({risk_level}) | Total Modules: {len(findings)}"
        h2_p2.font.size = Pt(10.5)
        h2_p2.font.color.rgb = MUTED_TEXT

        for f_idx, finding in enumerate(chunk):
            f_left = Inches(0.8 + ((f_idx % 2) * 5.95))
            f_top = Inches(1.4 + ((f_idx // 2) * 2.7))
            add_card(findings_slide, f_left, f_top, Inches(5.7), Inches(2.45))

            f_status = finding.get("status", "Unknown")
            f_sev = finding.get("severity", "Info")
            status_color = GREEN_ACCENT if f_status == "Pass" else (RGBColor(239, 68, 68) if f_sev == "High" else RGBColor(249, 115, 22))

            ftb = findings_slide.shapes.add_textbox(f_left + Inches(0.25), f_top + Inches(0.18), Inches(5.2), Inches(2.1))
            f_tf = ftb.text_frame
            f_tf.word_wrap = True
            f_tf.margin_left = f_tf.margin_top = f_tf.margin_right = f_tf.margin_bottom = 0

            fp1 = f_tf.paragraphs[0]
            fp1.text = f"{finding.get('check_name', 'Check')} — {f_status.upper()}"
            fp1.font.size = Pt(12)
            fp1.font.bold = True
            fp1.font.color.rgb = status_color

            fp2 = f_tf.add_paragraph()
            fp2.text = f"Severity: {f_sev} | Target: {url}"
            fp2.font.size = Pt(8.5)
            fp2.font.color.rgb = MUTED_TEXT
            fp2.space_after = Pt(6)

            fp3 = f_tf.add_paragraph()
            fp3.text = f"Evidence: {str(finding.get('evidence', ''))[:160]}"
            fp3.font.size = Pt(8.5)
            fp3.font.color.rgb = PRIMARY_TEXT
            fp3.space_after = Pt(4)

            fp4 = f_tf.add_paragraph()
            fp4.text = f"Remediation: {str(finding.get('remediation', ''))[:160]}"
            fp4.font.size = Pt(8.5)
            fp4.font.bold = True
            fp4.font.color.rgb = BLUE_ACCENT

    buffer = BytesIO()
    prs.save(buffer)
    return buffer.getvalue()


if __name__ == "__main__":
    pptx_bytes = generate_presentation_pptx()
    with open("presentation_zabingo.pptx", "wb") as f:
        f.write(pptx_bytes)
    print("SUCCESS_CUSTOM_PPTX")
