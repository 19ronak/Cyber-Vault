import type {
  PlainExplanationItem,
  PlainExplanationSection,
  ScanFinding,
  ScanRecord,
} from '../../src/types/security.ts';
import { isRiskContributingFinding } from './scoring.ts';

function addItem(
  items: PlainExplanationItem[],
  seenIds: Set<string>,
  item: PlainExplanationItem
): void {
  if (seenIds.has(item.id)) return;
  seenIds.add(item.id);
  items.push(item);
}

function addRec(recs: string[], seen: Set<string>, text: string): void {
  const key = text.trim().toLowerCase();
  if (!key || seen.has(key)) return;
  seen.add(key);
  recs.push(text.trim());
}

function buildCertaintySummary(scan: ScanRecord): string {
  const riskFindings = (scan.findings || []).filter(isRiskContributingFinding);
  const isConfirmedMalicious = scan.finalAssessment === 'Malicious';
  const hasMediumOrHigher = riskFindings.some(
    (f) => f.severity === 'medium' || f.severity === 'high' || f.severity === 'critical'
  );
  const isLowBand = scan.riskScore >= 10 && scan.riskScore < 30;
  const assetWord = scan.module === 'file' ? 'file' : 'link';

  const parts: string[] = [];
  if (isConfirmedMalicious) {
    parts.push(
      `Threat status: CONFIRMED MALICIOUS based on verified supporting evidence (${scan.module === 'file' ? 'an active antivirus match or threat-intelligence match' : 'an external threat-intelligence match'}).`
    );
  } else if (scan.finalAssessment === 'Suspicious') {
    parts.push(
      `Threat status: SUSPECTED, NOT CONFIRMED. ${riskFindings.length} warning indicator(s) were observed, which are reasons to stay cautious—not final proof that the ${assetWord} is malicious.`
    );
  } else if (scan.finalAssessment === 'Inconclusive' || scan.finalAssessment === 'Unsupported') {
    parts.push(
      `Threat status: INCONCLUSIVE. Some important checks could not be completed or the target could not be fully verified, so CyberVault cannot declare this ${assetWord} safe or malicious.`
    );
  } else {
    parts.push(
      `Threat status: NO SUSPICIOUS INDICATORS FOUND across the checks that ran. This is a good sign, though it does not guarantee every possible threat would be caught.`
    );
  }

  if (hasMediumOrHigher && isLowBand) {
    parts.push(
      `Why the overall score is ${scan.riskScore}/100 (${scan.riskLevel}) while a single finding is labeled higher severity: individual finding severity rates how serious one issue could be on its own, whereas the composite risk score adds up all findings together. One moderate finding by itself often stays in the Low Risk band.`
    );
  } else if (scan.finalAssessment === 'Suspicious' && isLowBand) {
    parts.push(
      `Why you see both "Suspicious" and "${scan.riskLevel}": "Suspicious" tells you at least one warning pattern appeared; "${scan.riskLevel}" (${scan.riskScore}/100) reflects the combined weight of all indicators found.`
    );
  }

  if (scan.riskScore >= 55 && !isConfirmedMalicious) {
    parts.push(
      `Although the score (${scan.riskScore}/100) is elevated because multiple warning patterns appeared together, no verified malware or threat-intelligence database has confirmed this ${assetWord} as malicious.`
    );
  }

  return parts.join(' ');
}

function explainLinkShieldFinding(
  f: ScanFinding,
  scan: ScanRecord,
  recs: string[],
  seenRecs: Set<string>
): PlainExplanationItem | null {
  const id = f.id.toLowerCase();
  const ud = scan.urlDetails;

  if (id.startsWith('ti_malicious_')) {
    addRec(recs, seenRecs, 'Do not open this link or enter any personal, banking, or login details.');
    addRec(recs, seenRecs, 'If you already opened it or typed a password, change that password immediately from an official website or app.');
    return {
      id: `px_${f.id}`,
      title: 'Known Dangerous Website Match',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Confirmed Threat',
      points: [
        `An external security reputation service (${f.detectionSource || 'threat intelligence'}) has actively flagged this web address as dangerous.`,
        'Reputation databases flag addresses after observing phishing pages, malware delivery, or other harmful activity.',
        'Opening this link could expose you to a fake login page, a scam, or unwanted downloads.',
        'Avoid opening this link completely and report or delete the message that contained it.',
      ],
    };
  }

  if (id.startsWith('ti_suspicious_')) {
    addRec(recs, seenRecs, 'Avoid visiting this link until you independently confirm it is legitimate.');
    return {
      id: `px_${f.id}`,
      title: 'Flagged as Suspicious by External Reputation Check',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        `An external reputation check (${f.detectionSource || 'threat intelligence'}) reported suspicious activity linked to this address.`,
        'This does not always mean every security vendor agrees, but it is a meaningful warning sign.',
        'Visiting the site could expose you to misleading content or attempts to collect your personal information.',
        'Wait and confirm the address through the organization’s official website before clicking.',
      ],
    };
  }

  if (id === 'confirmed_open_redirect') {
    addRec(recs, seenRecs, 'Do not rely on the first domain name in this link—verify the final destination website before entering any information.');
    return {
      id: `px_${f.id}`,
      title: 'Link Actually Forwards You to Another Website',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Observed Redirect',
      points: [
        'During safe redirect tracing, this link actively forwarded the request to a different external website.',
        'Attack messages sometimes use a familiar starting website to hide where the link actually takes you.',
        'If the final page is fraudulent, it could imitate a trusted service and ask for your login or payment details.',
        'Confirm that you expected the final destination domain before interacting with the page.',
      ],
    };
  }

  if (id === 'external_redirect_parameter' || id === 'embedded_external_redirect_param') {
    addRec(recs, seenRecs, 'Be cautious if the link sends you to a different website than the one shown at the start.');
    return {
      id: `px_${f.id}`,
      title: 'Contains a Redirect Parameter to Another Website',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Potential Risk (Unconfirmed)',
      points: [
        'This web address includes a built-in instruction (such as "redirect", "next", or "callback") that points to a different website.',
        'Many legitimate websites use redirect links for sign-in flows, but scammers can sometimes misuse them to forward people to unexpected pages.',
        'Seeing this parameter alone does NOT prove the website has a confirmed open-redirect vulnerability or is malicious.',
        'Double-check which website actually opens if you decide to follow this link, and never enter passwords on an unexpected site.',
      ],
    };
  }

  if (id === 'phishing_keywords' || id === 'contextual_phishing_keywords') {
    addRec(recs, seenRecs, 'Do not enter your login details unless you independently navigate to the official website yourself.');
    addRec(recs, seenRecs, 'If a message claims there is an urgent account problem, contact the service provider through its official app or support page.');
    return {
      id: `px_${f.id}`,
      title: 'Account, Login, or Urgent-Action Wording in the Link',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        'This link combines words commonly tied to account access, verification, billing, or urgency.',
        'While real login pages can use similar words, phishing messages frequently stack them together to pressure users into acting quickly.',
        'If the destination is fake, it could try to collect your password, verification code, or payment details.',
        'These words alone are a warning clue—not proof of phishing—so visit the official website directly instead of clicking this link.',
      ],
    };
  }

  if (id.startsWith('reserved_brand_pattern_') || id.includes('brand') || id.includes('lookalike') || id.includes('homoglyph')) {
    addRec(recs, seenRecs, 'Check the rightmost main domain name carefully before trusting any link mentioning a well-known brand.');
    const isRes = id.startsWith('reserved_brand_pattern_');
    return {
      id: `px_${f.id}`,
      title: isRes
        ? 'Well-Known Brand Name Used on a Reserved Example Domain'
        : 'Looks Similar to a Well-Known Brand or Website',
      kind: isRes ? 'context' : 'finding',
      severity: f.severity,
      certaintyLabel: isRes ? 'Test / Example Pattern' : 'Suspicious Indicator',
      points: isRes
        ? [
            'The front portion (subdomain) of this link mentions a recognizable brand, but the actual domain is reserved for examples or testing.',
            'On a real public website, placing a brand name inside the subdomain can trick readers into thinking they are visiting that brand.',
            'Because this domain cannot host a real public site, no active phishing risk is assigned here.',
            'Treat this link as an example or test address—still always verify the real main domain on everyday links.',
          ]
        : [
            'This web address uses wording or characters that resemble a familiar company or brand.',
            'Impostor websites often imitate trusted names so visitors feel safe entering personal information.',
            'If it is an impersonation site, typing your credentials or payment details would send them to someone else.',
            'Open the official website from your own bookmark or by typing its real address manually.',
          ],
    };
  }

  if (id === 'unencrypted_http' || id === 'http_reserved_domain') {
    const isRes = id === 'http_reserved_domain' || Boolean(ud?.domainClassification?.startsWith('reserved_'));
    if (!isRes) {
      addRec(recs, seenRecs, 'Do not enter passwords, card numbers, or private details on any page that uses HTTP instead of HTTPS.');
    }
    return {
      id: `px_${f.id}`,
      title: isRes
        ? 'Uses Unencrypted HTTP on a Reserved Example Domain'
        : 'Uses an Unencrypted HTTP Connection',
      kind: isRes ? 'context' : 'finding',
      severity: f.severity,
      certaintyLabel: isRes ? 'Informational' : 'Security Note',
      points: [
        'This link starts with "http://" rather than "https://", meaning the connection is not encrypted.',
        'On an unencrypted connection, sensitive information sent to the site could be easier for others on the same network to intercept or alter.',
        isRes
          ? 'Because this address uses a reserved testing/documentation domain, the HTTP prefix is noted for awareness rather than live interception risk.'
          : 'Not using HTTPS does not automatically prove a website is malicious, because some simple or older sites still use HTTP.',
        'Avoid entering passwords, banking information, or personal data on websites without HTTPS.',
      ],
    };
  }

  if (id.startsWith('reserved_domain_')) {
    return {
      id: `px_${f.id}`,
      title: 'Reserved Testing or Documentation Domain',
      kind: 'context',
      severity: 'info',
      certaintyLabel: 'Informational / Test Domain',
      points: [
        'This link uses a special domain name reserved for documentation, examples, or software testing (such as .example, example.com, .test, or .invalid).',
        'It is not evidence of a real, publicly operating website, and it is normal for live internet checks to be skipped.',
        'Suspicious-looking words or structure can still be reviewed as patterns, but the scan cannot claim this is a real malicious website.',
        'If you saw this in a training document or test case, no action is needed. If it arrived in a suspicious real message, treat the message itself cautiously.',
      ],
    };
  }

  if (id === 'excessive_subdomains') {
    return {
      id: `px_${f.id}`,
      title: 'Unusually Long Chain of Subdomains',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        'This address has many dot-separated words before the real website name.',
        'On phones and narrow browser bars, long prefixes can push the true domain name out of view.',
        'Attackers sometimes use this layout to make an unfamiliar site look like an official service.',
        'Read the main domain near the very end of the address (right before the first single "/") to confirm who actually owns it.',
      ],
    };
  }

  if (id === 'unusual_port') {
    return {
      id: `px_${f.id}`,
      title: 'Uses a Non-Standard Web Port',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        'Standard websites normally use port 80 (HTTP) or 443 (HTTPS), whereas this link explicitly specifies a different port number.',
        'Developers and internal tools legitimately use alternate ports, but suspicious phishing and staging servers sometimes use them too.',
        'Connecting to an unexpected port could lead to an unverified service or temporary page.',
        'Only visit links with unusual port numbers if you know and trust the exact service running there.',
      ],
    };
  }

  if (id === 'ip_address_host' || id === 'ip_literal_url') {
    addRec(recs, seenRecs, 'Avoid entering personal or login details on websites identified only by raw numbers instead of a domain name.');
    return {
      id: `px_${f.id}`,
      title: 'Uses a Raw IP Address Instead of a Website Name',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        'Instead of a normal website name (like company.com), this link points directly to a numeric internet address.',
        'Everyday companies rarely ask customers to log in or pay through raw IP numbers, though some technical devices do.',
        'Attackers sometimes use raw addresses to bypass simple filters or avoid registering a recognizable domain name.',
        'Do not enter credentials unless you specifically expect to connect to that device or server.',
      ],
    };
  }

  if (id === 'url_shortener') {
    addRec(recs, seenRecs, 'Check the true final destination before opening a shortened link from an unexpected sender.');
    return {
      id: `px_${f.id}`,
      title: 'Shortened Link Hides the Real Destination',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Informational / Caution',
      points: [
        'This link uses a link-shortening service that hides the full destination address.',
        'Short links are common on social media and marketing messages, so they are not automatically dangerous.',
        'Because you cannot tell where the link goes by looking at it, scammers can use shorteners to conceal unsafe pages.',
        'Avoid clicking shortened links sent unexpectedly, especially if they ask you to sign in or claim something is urgent.',
      ],
    };
  }

  if (id === 'url_credentials' || id === 'embedded_credentials') {
    addRec(recs, seenRecs, 'Do not click this link—the text before the "@" symbol may be trying to disguise the real website.');
    return {
      id: `px_${f.id}`,
      title: 'Deceptive "@" Login Trick Inside the Link',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        'This link places text before an "@" symbol inside the web address itself.',
        'Browsers treat everything before the "@" as login text and actually connect to the address AFTER the "@" symbol.',
        'Scammers use this trick to make a fake link look like it belongs to a trusted company.',
        'Avoid opening this link unless it is a technical tool you intentionally configured.',
      ],
    };
  }

  if (id === 'obfuscated_long_url' || id === 'double_encoding') {
    return {
      id: `px_${f.id}`,
      title: id === 'double_encoding' ? 'Heavily Encoded Text Inside the Link' : 'Unusually Long Web Address',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        id === 'double_encoding'
          ? 'Parts of this link are encoded multiple times (using symbols like %252F), which hides the readable destination.'
          : 'This web address is much longer than a typical everyday link.',
        'Complex encoding and very long addresses make it harder for normal readers and some email filters to see where the link leads.',
        'While tracking tags and app callbacks can make legitimate links long, attackers also use clutter to disguise harmful parameters.',
        'Review the full destination carefully before clicking, especially if the link arrived unexpectedly.',
      ],
    };
  }

  if (id === 'redirect_loop_detected' || id === 'excessive_redirects' || id === 'cross_domain_redirect') {
    addRec(recs, seenRecs, 'Verify the final destination website before trusting any page reached after redirects.');
    return {
      id: `px_${f.id}`,
      title:
        id === 'redirect_loop_detected'
          ? 'Link Kept Forwarding in a Loop'
          : id === 'excessive_redirects'
            ? 'Link Forwarded Through Multiple Websites'
            : 'Link Forwarded to a Different Domain',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Observed Redirect Behavior',
      points: [
        f.explanation,
        'Multiple redirects or loops can be caused by normal tracking systems or broken settings, but attackers also chain redirects to obscure the final page.',
        'You could end up on a different site than the one originally shown in your message or browser.',
        f.recommendedAction,
      ],
    };
  }

  if (id === 'redirect_ssrf_blocked') {
    addRec(recs, seenRecs, 'Do not open links that attempt to redirect to private, local, or internal network addresses.');
    return {
      id: `px_${f.id}`,
      title: 'Blocked Redirect Toward a Private or Internal Address',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Security Policy Block',
      points: [
        'This link attempted to redirect toward an internal, local, or private network address rather than a public website.',
        'CyberVault blocked that hop automatically to prevent unsafe access to internal services.',
        'Unexpected links pointing at internal addresses can indicate misconfiguration or an attempt to target local resources.',
        'Do not follow this link unless you are a network administrator intentionally checking a private service.',
      ],
    };
  }

  if (id.includes('tls') || id.includes('cert') || id.includes('ssl')) {
    addRec(recs, seenRecs, 'Avoid submitting passwords or payment details when a website has certificate or security warnings.');
    return {
      id: `px_${f.id}`,
      title: f.name,
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Connection Security Warning',
      points: [
        f.explanation,
        'Security certificates help verify that you are connecting to the genuine website and that traffic is encrypted.',
        'A missing, expired, or mismatched certificate can mean a misconfigured site or a risky connection where data could be intercepted.',
        f.recommendedAction,
      ],
    };
  }

  if (id.includes('dns')) {
    return {
      id: `px_${f.id}`,
      title: f.name,
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Domain Lookup Issue',
      points: [
        f.explanation,
        'CyberVault could not verify normal public domain records for this address at scan time.',
        'A missing lookup does not prove the address is malicious—it could be inactive, mistyped, newly created, or temporarily unreachable.',
        f.recommendedAction,
      ],
    };
  }

  // Generic evidence-grounded fallback for any other finding
  if (f.recommendedAction) {
    addRec(recs, seenRecs, f.recommendedAction);
  }
  return {
    id: `px_${f.id}`,
    title: f.name,
    kind: isRiskContributingFinding(f) ? 'finding' : 'context',
    severity: f.severity,
    certaintyLabel: isRiskContributingFinding(f) ? 'Suspicious Indicator' : 'Informational',
    points: [
      f.explanation,
      f.whyItMatters,
      isRiskContributingFinding(f)
        ? 'This signal is a reason to stay cautious, though it should be weighed alongside the rest of the report rather than treated as final proof by itself.'
        : 'This note is provided for context and does not add risk points to your score.',
      f.recommendedAction,
    ].filter(Boolean),
  };
}

function explainFileSentryFinding(
  f: ScanFinding,
  scan: ScanRecord,
  recs: string[],
  seenRecs: Set<string>
): PlainExplanationItem | null {
  const id = f.id.toLowerCase();
  const fd = scan.fileDetails;
  const hasSimContext = Boolean(fd?.contentAnalysis?.mitigatingContext?.length);

  if (id === 'clamav_malware_detected' || id === 'external_intel_malicious') {
    addRec(recs, seenRecs, 'Do NOT open, run, or forward this file.');
    addRec(recs, seenRecs, 'Delete or quarantine the file immediately and run a full scan on your device if you already opened it.');
    return {
      id: `px_${f.id}`,
      title: 'Confirmed Threat Match',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Confirmed Malware',
      points: [
        id === 'clamav_malware_detected'
          ? 'An active ClamAV antivirus signature database matched this exact file as known malware or an antivirus test file.'
          : `An external security reputation service (${f.detectionSource || 'threat intelligence'}) has confirmed this exact file fingerprint (SHA-256) as malicious.`,
        'Unlike general warning clues, this finding is based on a direct match against known harmful software databases.',
        'Opening or running this file could harm your computer, steal information, or install unwanted software.',
        'Do not open the file. Remove it safely unless you are intentionally performing isolated security testing.',
      ],
    };
  }

  if (id === 'pdf_embedded_file_attachment') {
    addRec(recs, seenRecs, 'Do not open the file attached inside this PDF unless you trust both the document and the person who sent it.');
    return {
      id: `px_${f.id}`,
      title: 'PDF Contains an Embedded File Attachment',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator (Not Confirmed Malware)',
      points: [
        'This PDF document has another file stored inside it as an attachment.',
        'Some legitimate PDFs (such as portfolios, forms, or invoices) include attachments, but attackers also use them to bundle hidden payloads.',
        'Having an embedded attachment does NOT automatically mean this PDF contains malware. Because the inner attachment content was not deeply inspected, treat it as an unresolved item.',
        'Only open the attached file if you expected it from a trusted sender, or have it scanned separately first.',
      ],
    };
  }

  if (id.includes('javascript') || id.includes('script') || id.includes('open_action') || id.includes('launch')) {
    addRec(recs, seenRecs, 'Do not allow automatic scripts, actions, or commands inside this file to run unless you trust its source.');
    return {
      id: `px_${f.id}`,
      title: 'Contains Embedded Scripts or Automatic Actions',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        'This file contains a script or built-in action—a set of instructions that a reader or computer can run.',
        'Scripts can be used for helpful automation in legitimate files, but attackers also use them to carry out unwanted actions automatically.',
        'If harmful, a script could access data, change files, open suspicious websites, or download additional unwanted software.',
        'Do not run or approve actions inside this file unless you clearly understand its purpose and trust where it came from.',
      ],
    };
  }

  if (id.includes('macro')) {
    addRec(recs, seenRecs, 'Do NOT click "Enable Content" or "Enable Macros" if you open this document from an untrusted sender.');
    return {
      id: `px_${f.id}`,
      title: 'Macro-Enabled Document',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        'This office document contains macros, which are small built-in programs that automate tasks.',
        'Normal spreadsheets and templates sometimes use macros legitimately, so a macro alone is not proof of malware.',
        'However, attackers frequently hide harmful instructions inside macros that run when a user enables them.',
        'Keep macros disabled unless you completely trust the document author and expected a macro-enabled file.',
      ],
    };
  }

  if (id.includes('executable') || id === 'windows_pe_executable' || id === 'elf_executable') {
    addRec(recs, seenRecs, 'Only run executable program files obtained directly from verified, official publishers.');
    return {
      id: `px_${f.id}`,
      title: 'This File Is an Executable Program',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Informational / Caution',
      points: [
        'Instead of being a plain document or image, this file is a runnable program (executable).',
        'Programs can install software and make changes to your device; being executable does not automatically mean the file is malicious.',
        'If a program is malicious, running it could modify files, steal passwords, or install unwanted software on your computer.',
        'Only run it if you deliberately downloaded it from an official, trusted source—never run unexpected executables sent by email or chat.',
      ],
    };
  }

  if (id.includes('mismatch') || id.includes('spoof') || id.includes('double_ext')) {
    addRec(recs, seenRecs, 'Do not open this file until you verify what format it really is and confirm it with the sender.');
    return {
      id: `px_${f.id}`,
      title: id.includes('double_ext')
        ? 'Misleading Double File Extension'
        : 'File Name Does Not Match Actual File Format',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        id.includes('double_ext')
          ? 'The filename contains more than one extension (for example, pretending to be a document while ending in a runnable format).'
          : 'The filename extension suggests one kind of file, but the file’s internal header shows a different format.',
        'Sometimes files get misnamed accidentally, but attackers often disguise dangerous files so they look like harmless PDFs or photos.',
        'This mismatch is a strong warning sign, though it does not by itself confirm the file contains malware.',
        'Avoid opening it until the sender confirms why the filename and internal format do not match.',
      ],
    };
  }

  if (id.includes('entropy')) {
    return {
      id: `px_${f.id}`,
      title: 'Highly Compressed, Encrypted, or Random-Looking Data',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Weak Indicator (Needs Context)',
      points: [
        'The data inside this file appears highly random or packed—a measurement known as "entropy".',
        'Normal compressed PDFs, photos, videos, and ZIP files regularly have high entropy, so this happens frequently in safe files.',
        'Attackers can also compress or scramble harmful payloads to hide them from shallow scanners, which is why it is noted.',
        'High entropy alone does NOT prove a file is infected; consider it alongside the rest of the findings in this report.',
      ],
    };
  }

  if (id.includes('archive') || id.includes('traversal') || id.includes('compression_bomb')) {
    addRec(recs, seenRecs, 'Avoid extracting unknown archive files or running programs found inside them.');
    return {
      id: `px_${f.id}`,
      title: f.name,
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: 'Suspicious Indicator',
      points: [
        f.explanation,
        'Archive files bundle multiple items together, which can hide unexpected executables, oversized payloads, or risky folder paths.',
        'If extracted carelessly, suspicious entries could overwrite files or place harmful programs on your device.',
        f.recommendedAction,
      ],
    };
  }

  if (id.includes('phishing') || id.includes('credential_harvesting') || id.includes('financial_fraud') || id.includes('spam_scam') || id.includes('urgency') || id.includes('suspicious_instructions') || id.includes('confidential_request')) {
    const isSimulated = hasSimContext || Boolean(f.mitigatingContext);
    if (!isSimulated) {
      addRec(recs, seenRecs, 'Do not click links, share passwords, or send money requested inside an unexpected file.');
    } else {
      addRec(recs, seenRecs, 'Confirm whether you actually expected this simulated or training sample before sharing or acting on anything inside it.');
    }
    return {
      id: `px_${f.id}`,
      title: isSimulated
        ? `${f.name} (Labelled as Test / Simulated Context)`
        : f.name,
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: isSimulated ? 'Simulated / Sample Context (Unconfirmed Threat)' : 'Suspicious Content Pattern',
      points: isSimulated
        ? [
            'The text inside this file contains wording that resembles a real phishing, scam, or urgent account-threat message.',
            'However, the document also identifies itself as a simulated, educational, or test sample. CyberVault keeps the warning visible because real attackers can also add fake disclaimers.',
            'If this wording appeared in an unexpected real message, it could try to trick someone into opening a fake website, sharing passwords, or taking hasty action.',
            'This does NOT confirm the file is malware. If you expected a test sample, you can review it as an example; otherwise verify the sender independently.',
          ]
        : [
            f.explanation,
            f.whyItMatters,
            'These wording patterns do NOT confirm the file is infected with malware, but they are commonly used to manipulate readers into unsafe actions.',
            f.recommendedAction,
          ],
    };
  }

  if (id.includes('suspicious_embedded_urls') || id.includes('content_suspicious_embedded_urls')) {
    addRec(recs, seenRecs, 'Do not click links extracted from suspicious documents—inspect them separately first.');
    return {
      id: `px_${f.id}`,
      title: 'Suspicious Web Link(s) Found Inside This File',
      kind: 'finding',
      severity: f.severity,
      certaintyLabel: scan.finalAssessment === 'Malicious' ? 'Confirmed Threat' : 'Suspicious Indicator',
      points: [
        f.explanation,
        'Documents sometimes hide deceptive web links inside readable text, buttons, or clickable annotations.',
        'Clicking a dangerous link could take you to a fake login page or scam website.',
        'Do not open the link directly; verify the destination through an official website instead.',
      ],
    };
  }

  if (id.includes('yara_')) {
    const isTest = id.includes('eicar');
    if (!isTest) {
      addRec(recs, seenRecs, 'Avoid running this file until a full antivirus check or specialist review confirms it is safe.');
    }
    return {
      id: `px_${f.id}`,
      title: isTest ? 'Harmless Antivirus Test Pattern (EICAR)' : 'Suspicious Pattern Matched by Built-in Scanner',
      kind: isTest ? 'context' : 'finding',
      severity: f.severity,
      certaintyLabel: isTest ? 'Test Signature (Not Real Malware)' : 'Pattern Match (Unconfirmed)',
      points: isTest
        ? [
            'This file contains the harmless EICAR standard test text used worldwide to check whether security scanners are working.',
            'It is NOT real malware and cannot harm your computer on its own.',
            'If you intentionally downloaded or created this file for testing, this match shows the built-in pattern matcher works as expected.',
            'If you did not expect a test file, verify where it came from or delete it.',
          ]
        : [
            f.explanation,
            'Pattern-based rules look for specific text or byte clues sometimes seen in unwanted scripts or risky files.',
            'A pattern match is a useful warning clue, though legitimate technical files can occasionally trigger similar rules.',
            f.recommendedAction,
          ],
    };
  }

  if (f.recommendedAction) {
    addRec(recs, seenRecs, f.recommendedAction);
  }
  return {
    id: `px_${f.id}`,
    title: f.name,
    kind: isRiskContributingFinding(f) ? 'finding' : 'context',
    severity: f.severity,
    certaintyLabel: isRiskContributingFinding(f) ? 'Suspicious Indicator' : 'Informational',
    points: [
      f.explanation,
      f.whyItMatters,
      isRiskContributingFinding(f)
        ? 'This finding is a warning indicator rather than confirmed malware on its own.'
        : 'This note is informational and does not add risk points.',
      f.recommendedAction,
    ].filter(Boolean),
  };
}

export function buildPlainExplanation(scan: ScanRecord): PlainExplanationSection {
  const isFile = scan.module === 'file';
  const heading = isFile
    ? 'What This File Means for You'
    : 'What This Link Means for You';

  const items: PlainExplanationItem[] = [];
  const seenIds = new Set<string>();
  const recommendations: string[] = [];
  const seenRecs = new Set<string>();

  const riskFindings = (scan.findings || []).filter(isRiskContributingFinding);
  const infoFindings = (scan.findings || []).filter((f) => !isRiskContributingFinding(f));

  // Overview sentence answering "Is it safe to use?"
  let overview = '';
  if (scan.finalAssessment === 'Malicious') {
    overview = isFile
      ? 'This file should NOT be opened or run. Confirmed evidence matched a known dangerous threat.'
      : 'This link should NOT be opened. Verified reputation evidence flagged it as dangerous.';
  } else if (scan.finalAssessment === 'Suspicious') {
    overview = isFile
      ? `This file contains ${riskFindings.length} warning indicator(s), so treat it cautiously until its source is verified. No confirmed malware match was established, so this report highlights potential risks rather than proving infection.`
      : `This link contains ${riskFindings.length} warning indicator(s), so do not enter personal or login details unless you confirm it belongs to the real service. No external threat database confirmed it as actively malicious.`;
  } else if (scan.finalAssessment === 'Inconclusive' || scan.finalAssessment === 'Unsupported') {
    overview = isFile
      ? 'CyberVault could not inspect every part of this file, so it cannot be declared safe or malicious. Use caution and verify who sent it before opening.'
      : 'Some checks on this link could not be completed, so CyberVault cannot confirm whether it is safe or dangerous. Avoid entering sensitive information until you verify it independently.';
  } else {
    overview = isFile
      ? 'No suspicious patterns were found in the checks that ran on this file. However, no automated scan can guarantee a file is 100% free of unknown threats—always consider whether you trust the sender.'
      : 'No warning signs were found in the checks that ran on this link. Still, passing automated checks does not guarantee a website is trustworthy—always double-check the address before sharing sensitive details.';
  }

  // 1. Explain actual findings (risk-contributing first, then relevant info)
  for (const f of [...riskFindings, ...infoFindings]) {
    const explained = isFile
      ? explainFileSentryFinding(f, scan, recommendations, seenRecs)
      : explainLinkShieldFinding(f, scan, recommendations, seenRecs);
    if (explained) addItem(items, seenIds, explained);
  }

  // 2. FileSentry-specific contextual items: embedded URLs, entropy reassurance, scanner coverage
  if (isFile && scan.fileDetails) {
    const fd = scan.fileDetails;

    // Embedded reserved URL explanation (e.g. account-security-check.invalid)
    const reservedUrls = (fd.contentAnalysis?.extractedUrls || []).filter(
      (u) => u.domainClassification && u.domainClassification.startsWith('reserved_')
    );
    if (reservedUrls.length > 0) {
      const sampleUrl = reservedUrls[0];
      addItem(items, seenIds, {
        id: 'px_fs_reserved_url',
        title: 'Embedded Link Uses a Reserved Test or Invalid Domain',
        kind: 'context',
        severity: 'info',
        certaintyLabel: sampleUrl.finalAssessment === 'Inconclusive' ? 'Inconclusive (Reserved Domain)' : 'Test / Documentation Domain',
        points: [
          `This file contains a web address (${sampleUrl.normalizedUrl}) pointing to a domain reserved for testing, documentation, or invalid examples.`,
          'Because that domain is not a real, publicly operating website, live website checks and reputation lookups are unavailable.',
          sampleUrl.indicators.length > 1
            ? 'The wording inside the link can still look suspicious, which is why it is noted for review—not as confirmed phishing.'
            : 'The scan preserves the link for transparency without claiming it is an active malicious website.',
          'Avoid relying on the link to sign in anywhere; if this is a test sample, the reserved domain is expected.',
        ],
      });
    }

    // High entropy note when no dedicated entropy finding already appeared
    const hasEntropyFinding = (scan.findings || []).some((f) => f.id.toLowerCase().includes('entropy'));
    if (!hasEntropyFinding && fd.entropy >= 7.2) {
      addItem(items, seenIds, {
        id: 'px_fs_high_entropy',
        title: 'Why the File’s Randomness Score (Entropy) Is High',
        kind: 'reassurance',
        severity: 'info',
        certaintyLabel: 'Informational',
        points: [
          `This file has an entropy score of ${fd.entropy} out of 8.0, meaning its bytes look highly packed or random.`,
          `Normal compressed files (like ${fd.detectedType}) regularly have high entropy, so this is very common and expected.`,
          'High entropy alone does NOT prove that a file is encrypted to hide malware or infected.',
          'Focus on actual security findings and whether you trust the file’s source rather than entropy by itself.',
        ],
      });
    }

    // ClamAV & Native YARA honest coverage explanations
    const mi = fd.malwareInspection;
    if (mi && (!mi.clamav.available || !mi.yara.nativeBinaryAvailable)) {
      const missingList = [
        !mi.clamav.available ? 'ClamAV antivirus scanning' : null,
        !mi.yara.nativeBinaryAvailable ? 'native YARA rule scanning' : null,
      ]
        .filter(Boolean)
        .join(' and ');

      addItem(items, seenIds, {
        id: 'px_fs_scanner_coverage',
        title: 'Some Antivirus Scanning Methods Were Unavailable',
        kind: 'coverage',
        severity: 'info',
        certaintyLabel: 'Coverage Limitation',
        points: [
          `During this scan, ${missingList} ${missingList.includes(' and ') ? 'were' : 'was'} unavailable on this server.`,
          mi.yara.builtinMatcherStatus === 'completed'
            ? `CyberVault still completed file-format checks, content inspection, and its built-in JavaScript pattern matcher (${mi.yara.rulesLoaded} rule(s)). This built-in matcher is NOT native YARA.`
            : 'CyberVault still completed the available file-format and static inspection checks.',
          'Static checks cannot replace a complete antivirus database scan. Do not assume the file is 100% malware-free just because no threat was flagged.',
          'If the file came from an unknown source, also scan it with up-to-date antivirus software on your device before opening it.',
        ],
      });
      addRec(
        recommendations,
        seenRecs,
        'Because full antivirus scanning was unavailable here, consider scanning untrusted files with your local up-to-date antivirus before opening them.'
      );
    }

    // Zero pattern matches reassurance (honest limitation)
    if (mi && mi.yara.builtinMatcherStatus === 'completed' && mi.yara.matches.length === 0) {
      addItem(items, seenIds, {
        id: 'px_fs_zero_pattern_matches',
        title: 'Built-in Pattern Matcher Found No Matches',
        kind: 'reassurance',
        severity: 'info',
        certaintyLabel: 'No Pattern Match (Not Proof of Safety)',
        points: [
          `CyberVault’s built-in JavaScript pattern matcher checked ${mi.yara.rulesLoaded} rule(s) and found zero matches.`,
          'That is a reassuring result for those known patterns, but brand-new or unusual threats may not match existing rules.',
          'This zero-match result does not prove the file is harmless or that a full antivirus scan passed.',
          'Always weigh this result together with who sent the file and any other warnings in this report.',
        ],
      });
    }

    // OCR limitation
    if (fd.contentAnalysis && !fd.contentAnalysis.ocrAvailable && fd.contentAnalysis.ocrNote && fd.contentAnalysis.wordCount === 0) {
      addItem(items, seenIds, {
        id: 'px_fs_ocr_unavailable',
        title: 'Image Text Could Not Be Read (OCR Unavailable)',
        kind: 'limitation',
        severity: 'info',
        certaintyLabel: 'Coverage Limitation',
        points: [
          'No selectable text was found in this file, and image-reading software (OCR) is not installed on this server.',
          'If this file contains scanned pages or screenshots of text, CyberVault could not inspect those words for scams or suspicious links.',
          'This limitation does not mean the file is safe or malicious—it simply means visual text went unread.',
          'Review scanned or image-based files carefully if they arrived from an unfamiliar sender.',
        ],
      });
    }
  }

  // 3. LinkShield-specific coverage items (disabled/unavailable TI, skipped TLS/DNS)
  if (!isFile) {
    const tiDisabledOrMissing = (scan.threatIntel || []).filter((t) =>
      ['disabled', 'missing_api_key', 'unavailable', 'error', 'timeout', 'rate_limited', 'auth_failed'].includes(t.status)
    );
    if (tiDisabledOrMissing.length > 0 && tiDisabledOrMissing.length === (scan.threatIntel || []).length) {
      const anyFailed = tiDisabledOrMissing.some((t) =>
        ['error', 'timeout', 'rate_limited', 'auth_failed'].includes(t.status)
      );
      addItem(items, seenIds, {
        id: 'px_ls_ti_unavailable',
        title: anyFailed
          ? 'External Reputation Checks Could Not Complete'
          : 'External Reputation Checks Were Not Run',
        kind: 'limitation',
        severity: 'info',
        certaintyLabel: 'Coverage Limitation',
        points: [
          anyFailed
            ? 'One or more external reputation services returned an error or timed out during this scan.'
            : 'External reputation databases (such as VirusTotal or Google Safe Browsing) were disabled or not configured for this scan.',
          'Because those checks did not produce a verified answer, this report does not know whether outside security vendors have flagged this link.',
          'An unavailable or failed reputation check does NOT mean the website is clean or safe.',
          'Be extra cautious with unfamiliar links, and avoid entering passwords until you verify the destination independently.',
        ],
      });
    }

    const ud = scan.urlDetails;
    if (
      ud &&
      ud.networkOutcome !== 'completed' &&
      ud.networkOutcome !== 'redirect_inspection_completed' &&
      ud.networkOutcome !== 'reserved_domain'
    ) {
      addItem(items, seenIds, {
        id: 'px_ls_incomplete_network',
        title: 'Some Live Website Checks Could Not Finish',
        kind: 'limitation',
        severity: 'info',
        certaintyLabel: 'Coverage Limitation',
        points: [
          `One or more live checks (DNS, security certificate, or redirect tracing) could not complete: ${ud.networkOutcomeDetail || ud.networkOutcome}.`,
          'This means CyberVault does not have complete live evidence about the website behind this link.',
          'An incomplete check does not mean the site is safe or malicious.',
          'Avoid entering personal or login details until you verify the destination through an official source.',
        ],
      });
    }
  }

  // Ensure sensible, context-matched fallback recommendations when none were added
  if (recommendations.length === 0) {
    if (isFile) {
      if (scan.finalAssessment === 'Clean') {
        addRec(recommendations, seenRecs, 'Even when no warnings are found, only open files you were expecting from a trusted sender.');
        addRec(recommendations, seenRecs, 'Keep your device’s own antivirus and software up to date.');
      } else {
        addRec(recommendations, seenRecs, 'Verify the file with the sender through a trusted channel before opening it.');
        addRec(recommendations, seenRecs, 'Avoid enabling editing, macros, or running attachments from unfamiliar sources.');
      }
    } else {
      if (scan.finalAssessment === 'Clean') {
        addRec(recommendations, seenRecs, 'Double-check the website domain before entering passwords or payment information.');
        addRec(recommendations, seenRecs, 'Be cautious with unexpected links received in emails, texts, or chat messages.');
      } else {
        addRec(recommendations, seenRecs, 'Do not enter passwords or personal data until you verify the domain independently.');
        addRec(recommendations, seenRecs, 'Visit the organization’s official website directly instead of following an unverified link.');
      }
    }
  }

  // Clean-scan positive summary grounded strictly in checks that actually completed
  if (scan.finalAssessment === 'Clean' && !isFile && scan.urlDetails) {
    const ud = scan.urlDetails;
    const cleanPoints: string[] = [
      'No suspicious URL indicators were identified by the checks that ran on this link.',
    ];
    const hasResolvedIps =
      (ud.domainInfo?.aRecords?.length ?? 0) > 0 ||
      (ud.domainInfo?.aaaaRecords?.length ?? 0) > 0;
    if (ud.domainInfo?.dnsStatus === 'resolved' || hasResolvedIps) {
      cleanPoints.push('DNS resolution completed successfully for this hostname.');
    }
    if (ud.tlsInfo?.valid === true) {
      cleanPoints.push(
        `The HTTPS certificate was valid and matched the requested hostname${ud.tlsInfo.protocol ? ` (${ud.tlsInfo.protocol})` : ''}.`
      );
    }
    if (ud.redirectChain?.checked) {
      if (ud.redirectChain.redirectStatus === 'no_redirect_observed') {
        cleanPoints.push('Redirect inspection completed and no redirect was observed.');
      } else {
        cleanPoints.push(`Redirect inspection completed (${ud.redirectChain.totalRedirects} redirect(s) observed).`);
      }
    }
    cleanPoints.push(
      'A clean automated result does not guarantee that a website is trustworthy—always check the address before entering sensitive information.'
    );
    items.unshift({
      id: 'px_ls_clean_checks',
      title: 'What Completed Cleanly in This Scan',
      kind: 'reassurance',
      severity: 'info',
      certaintyLabel: 'Clean on Executed Checks',
      points: cleanPoints.slice(0, 4),
    });
    if (cleanPoints.length > 4) {
      // Keep the non-guarantee caveat visible in the 4th bullet if we trimmed
      items[0].points[3] = cleanPoints[cleanPoints.length - 1];
      if (ud.redirectChain?.checked && ud.redirectChain.redirectStatus === 'no_redirect_observed') {
        items[0].points[2] = `${items[0].points[2]} Redirect inspection completed and no redirect was observed.`;
      }
    }
  } else if (scan.finalAssessment === 'Clean' && isFile && scan.fileDetails) {
    const fd = scan.fileDetails;
    const cleanPoints: string[] = [
      `No suspicious indicators were found in the checks that ran on this ${fd.detectedType}.`,
      `File identity, cryptographic fingerprints (SHA-256), and entropy (${fd.entropy}/8.0) were verified against the uploaded bytes.`,
    ];
    if (fd.contentAnalysis?.extractionStatus === 'extracted') {
      cleanPoints.push(
        `Text extraction completed (${fd.contentAnalysis.wordCount.toLocaleString()} word(s), ${fd.contentAnalysis.extractedUrls.length} URL(s) inspected) with no suspicious content patterns.`
      );
    }
    cleanPoints.push(
      'A clean result only reflects the checks that actually ran and does not guarantee a file is free of unknown threats.'
    );
    items.unshift({
      id: 'px_fs_clean_checks',
      title: 'What Completed Cleanly in This Scan',
      kind: 'reassurance',
      severity: 'info',
      certaintyLabel: 'Clean on Executed Checks',
      points: cleanPoints.slice(0, 4),
    });
  }

  // Guarantee at least one item even on completely empty clean scans
  if (items.length === 0) {
    items.push({
      id: 'px_generic_none',
      title: isFile ? 'No Suspicious Patterns Were Observed' : 'No Suspicious Indicators Were Observed',
      kind: 'reassurance',
      severity: 'info',
      certaintyLabel: 'No Indicators Found',
      points: [
        isFile
          ? 'The checks that ran on this file did not flag any suspicious structures, misleading extensions, or risky wording.'
          : 'The checks that ran on this link did not flag phishing wording, suspicious redirects, or structural anomalies.',
        'Passing these checks is encouraging, though no automated tool can catch every possible new scam or threat.',
        'Always think about the context—who sent it, whether you expected it, and what it asks you to do.',
        'If anything still feels unusual, verify it independently before clicking or opening.',
      ],
    });
  }

  return {
    heading,
    overview,
    certaintySummary: buildCertaintySummary(scan),
    items,
    recommendations,
  };
}
