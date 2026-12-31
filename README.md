# PhishGuard

Review an email in your browser and see which of 11 warning signs contributed to the result. The analyser runs without a backend, third-party fonts, analytics or remote link checks.

[Open PhishGuard](https://r4hul-s3thi.github.io/phishing-email-analyser/) · [Scoring rules](analyser.js) · [File import](intake.js) · [Regression tests](analyser.test.cjs)

## Try it in a minute

1. Click **Meeting sample**, then **Analyse Email**. The result has zero points. An absent Reply-To field stays unknown.
2. Click **Edit message** and choose **Suspicious sample**. Review the reported authentication failures and the sender mismatch. The result is capped at 100.
3. Click **Download redacted report**. The text file contains the assessment, triggered rules, weights and unknown results. It omits the message, sender, headers and URLs.
4. Click **Check another email** to clear the inputs.

## Read the result

A score counts warning signs. It cannot confirm whether a message is genuine. For a sensitive or unexpected request, verify the sender using contact details you already trust.

| Score | Label | What it means |
| --- | --- | --- |
| 0–14 | Looks Clean | Few rules fired. Missing information still matters. |
| 15–39 | Low Risk | Review the flagged details before acting. |
| 40–69 | Suspicious | Pause and verify through a separate channel. |
| 70–100 | Likely Phishing | Leave links and attachments unopened. Report the message. |

Each rule contributes at most once. For example, a generic greeting adds 8, two urgency phrases add 15, and a shortened URL adds 20. The total is **43** even if the same link appears twice.

| Rule | Points |
| --- | ---: |
| Lookalike sender or link domain | 25 |
| SPF failure or softfail | 20 |
| Suspicious or shortened links | 20 |
| Request for sensitive details | 20 |
| DKIM failure | 18 |
| DMARC failure | 18 |
| Urgency or scare language | 15 |
| Potentially risky attachment reference | 15 |
| Different From and Reply-To domains | 12 |
| Encoded characters | 10 |
| Generic greeting | 8 |

## Inputs and limits

Paste the email body and, if available, its raw headers and sender address. The authentication rules read results from the supplied headers. Those headers can be incomplete or misleading. PhishGuard does not query DNS, authenticate signatures or open attachments.

The file reader accepts UTF-8 or ASCII `.txt` files and single-part plain-text `.eml` messages up to 512 KiB with 7-bit or 8-bit transfer encoding. For HTML, multipart or encoded messages, paste the visible text and original headers. Imported content stays text. The app neither renders message HTML nor follows email links.

## Develop and verify

Open `index.html` directly or serve this folder over HTTP. Run the tests with Node.js 22 or newer.

```sh
node --test analyser.test.cjs
```

The tests cover ordinary brand mentions, folded authentication results, misleading subject lines, lookalike domains, score thresholds, file parsing and report privacy. To check network behaviour, open the browser network panel after the app loads and analyse both samples. No email data should appear in a request.

GitHub Pages can serve the repository root directly. Keep `index.html`, `style.css`, `analyser.js` and `intake.js` together.

Built by [Rahul Sethi](https://github.com/r4hul-s3thi).
