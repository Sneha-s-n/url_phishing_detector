
from flask import Flask, render_template, request
from detector import analyze_url, analyze_email

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    email_result = None

    scanned_url = ""
    sender = ""
    subject = ""
    email_body = ""

    active_panel = "url"

    if request.method == "POST":

        action = request.form.get("action")
        active_panel = action if action in ("url", "email") else "url"

        if action == "url":

            scanned_url = request.form.get("url", "").strip()

            if scanned_url:
                result = analyze_url(scanned_url)

        elif action == "email":

            sender = request.form.get("sender", "").strip()
            subject = request.form.get("subject", "").strip()
            email_body = request.form.get("email_body", "").strip()

            if sender or subject or email_body:
                email_result = analyze_email(
                    sender,
                    subject,
                    email_body
                )

    return render_template(
        "index.html",
        result=result,
        email_result=email_result,
        scanned_url=scanned_url,
        sender=sender,
        subject=subject,
        email_body=email_body,
        active_panel=active_panel
    )


if __name__ == "__main__":
    app.run(debug=True)
