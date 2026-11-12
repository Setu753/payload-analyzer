from flask import Flask, jsonify, render_template, request

from decoder import decode_payload, extract_candidates
from detectors import analyze


app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/decode", methods=["POST"])
def decode():

    data = request.get_json(silent=True) or {}

    payload = data.get("payload", "")

    if not isinstance(payload, str):
        return jsonify({
            "error": "Invalid input"
        }), 400

    payload = payload.strip()

    if not payload:
        return jsonify({
            "error": "Payload is empty"
        }), 400

    candidates = extract_candidates(payload)

    # Jeżeli użytkownik wkleił pojedynczy payload
    if not candidates:
        candidates = [payload]

    results = []

    for candidate in candidates:

        layers = decode_payload(candidate)

        # Analizujemy KAŻDĄ warstwę
        all_findings = []

        for layer in layers:

            findings = analyze(
                layer["value"]
            )

            for finding in findings:

                finding = finding.copy()

                finding["layer"] = layer["layer"]
                finding["operation"] = layer["operation"]

                all_findings.append(
                    finding
                )

        # Usuwamy duplikaty
        unique = {}

        for finding in all_findings:

            key = (
                finding["type"],
                finding["name"],
                finding["layer"],
            )

            unique[key] = finding

        results.append({
            "input": candidate,
            "layers": layers,
            "final": layers[-1]["value"],
            "findings": list(unique.values()),
        })

    return jsonify({
        "results": results
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=6767,
        debug=False,
    )
