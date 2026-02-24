// background.js - Service Worker
// Handles Gemini AI API calls for email security analysis.

const GEMINI_ENDPOINT =
  'https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent';

function buildPrompt(emailData) {
  const linksText =
    emailData.links.length > 0
      ? emailData.links.map((l) => `- "${l.text}" → ${l.href}`).join('\n')
      : 'No links found in this email.';

  return `You are a cybersecurity expert analyzing an email for security threats.

Analyze the following email and return ONLY a valid JSON object matching this exact structure (no markdown, no explanation, just JSON):

{
  "riskRating": "LOW",
  "summary": "A 2-3 sentence plain-English summary of the security analysis.",
  "indicators": [
    {
      "category": "phishing",
      "severity": "high",
      "description": "Specific observation about a threat found."
    }
  ],
  "suspiciousLinks": [
    {
      "displayText": "The text shown to the user",
      "actualUrl": "https://actual-destination.com",
      "reason": "Why this link is suspicious"
    }
  ],
  "recommendations": [
    "Do not click any links in this email.",
    "Report this email to your IT department."
  ]
}

Valid values:
- riskRating: LOW, MEDIUM, HIGH, or CRITICAL
- category: phishing, spoofing, urgency, suspicious_links, header_anomaly, social_engineering, or malware
- severity: low, medium, or high

What to check for:
- Phishing attempts and deceptive language designed to steal credentials or information
- Sender impersonation: display name differs from the actual sending email domain
- Urgency or pressure tactics intended to cause hasty, unconsidered action
- Links where the visible text does not match the actual destination URL
- Requests for passwords, financial details, or sensitive personal information
- Suspicious or unexpected domains in links (typosquatting, lookalike domains)
- Impersonation of known brands, companies, or authority figures
- Grammar or spelling patterns commonly seen in phishing emails
- Mismatched or unusual sender infrastructure

EMAIL TO ANALYZE:
Subject: ${emailData.subject}
From: ${emailData.senderName} <${emailData.senderEmail}>
Date: ${emailData.date}

Body:
${emailData.body.substring(0, 8000)}

Links found in this email:
${linksText.substring(0, 2000)}`;
}

async function analyzeEmail(emailData) {
  const { geminiApiKey } = await chrome.storage.local.get('geminiApiKey');
  if (!geminiApiKey) {
    throw new Error(
      'No API key configured. Open the extension settings to add your Gemini API key.'
    );
  }

  const prompt = buildPrompt(emailData);

  const response = await fetch(`${GEMINI_ENDPOINT}?key=${geminiApiKey}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      contents: [{ parts: [{ text: prompt }] }],
      generationConfig: {
        temperature: 0.1,
        maxOutputTokens: 2048,
        responseMimeType: 'application/json',
      },
    }),
  });

  if (!response.ok) {
    const errorBody = await response.text();
    throw new Error(
      `Gemini API error (${response.status}): ${errorBody.substring(0, 300)}`
    );
  }

  const data = await response.json();
  let rawText = data.candidates?.[0]?.content?.parts?.[0]?.text;

  if (!rawText) {
    throw new Error('Gemini returned an empty response. Please try again.');
  }

  // Strip markdown code fences if the model wraps output despite JSON mode
  rawText = rawText.trim();
  if (rawText.startsWith('```')) {
    rawText = rawText
      .replace(/^```(?:json)?\s*\n?/, '')
      .replace(/\n?```\s*$/, '');
  }

  return JSON.parse(rawText);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'ANALYZE_EMAIL') {
    analyzeEmail(message.payload)
      .then((result) => sendResponse({ result }))
      .catch((err) => sendResponse({ error: err.message }));
    return true; // Keep message channel open for async response
  }
});
