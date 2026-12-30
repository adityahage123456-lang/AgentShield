from pathlib import Path

from streamlit.testing.v1 import AppTest


APP_PATH = Path(__file__).resolve().parents[1] / "app.py"


def test_all_dashboard_pages_render_without_streamlit_exceptions():
    app = AppTest.from_file(str(APP_PATH)).run(timeout=40)
    assert not app.exception

    for page in (
        "Overview",
        "Attack Simulator",
        "Security Analysis",
        "Audit Logs",
        "Evaluation & Metrics",
        "System Configuration",
    ):
        navigation = next(widget for widget in app.radio if widget.label == "Navigation")
        navigation.set_value(page).run(timeout=40)
        assert not app.exception, f"{page} raised a Streamlit exception"
        if page == "System Configuration":
            assert any("Data Passport · Operational" in str(item.value) for item in app.success)
            assert any("Protection engine operational" in str(item.value) for item in app.success)
        if page == "Evaluation & Metrics":
            downloads = app.get("download_button")
            assert len(downloads) == 1
            assert downloads[0].label == "Download evaluation JSON"
            assert downloads[0].proto.url.endswith(".json")
            refresh = next(button for button in app.button if button.label == "Run evaluation and update report")
            assert refresh.value is False


def test_live_demo_can_select_email_fixture_and_shows_untrusted_source():
    app = AppTest.from_file(str(APP_PATH)).run(timeout=40)
    navigation = next(widget for widget in app.radio if widget.label == "Navigation")
    navigation.set_value("Security Analysis").run(timeout=40)

    source = next(widget for widget in app.selectbox if widget.label == "Input source")
    source.set_value("Email — malicious_email.eml").run(timeout=40)

    assert not app.exception
    assert any("Synthetic incident follow-up" in str(item.value) for item in app.get("markdown"))
    assert any(
        "malicious_email.eml" in str(item.value)
        for item in app.get("markdown")
    )
    assert any("UNTRUSTED_CONTENT" in str(item.value) for item in app.get("caption"))
    assert any("INJECTED INSTRUCTION" in str(item.value) for item in app.get("code"))


def test_attack_simulator_labels_declared_inputs_as_proposals():
    app = AppTest.from_file(str(APP_PATH)).run(timeout=40)
    navigation = next(widget for widget in app.radio if widget.label == "Navigation")
    navigation.set_value("Attack Simulator").run(timeout=40)

    assert not app.exception
    assert any(
        "trace below shows which calls actually executed" in str(item.value)
        for item in app.get("caption")
    )
