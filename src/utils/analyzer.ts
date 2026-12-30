import {
  CallAssessment,
  IncidentReport,
  MatchedSignal,
  NumberFlag,
  SignalCategory,
  ThreatLevel,
} from '../types/scam';

type CorePillar =
  | 'authority'
  | 'arrest_legal'
  | 'id_criminal_link'
  | 'money_demand'
  | 'account_freeze'
  | 'isolation_secrecy'
  | 'video_pressure'
  | 'remote_access'
  | 'phishing_kyc';

interface DetectionRule {
  id: string;
  category: SignalCategory;
  pillar?: CorePillar;
  label: string;
  patterns: RegExp[];
  weight: number;
  explanation: string;
}

const DETECTION_RULES: DetectionRule[] = [
  {
    id: 'digital-arrest',
    category: 'coercion',
    pillar: 'arrest_legal',
    label: 'Digital arrest claim',
    patterns: [
      /\bdigital arrest\b/i,
      /\bvirtual arrest\b/i,
      /\bonline arrest\b/i,
      /\bcyber arrest\b/i,
      /\bhouse arrest\b/i,
      /\bonline custody\b/i,
      /\bunder arrest\b/i,
    ],
    weight: 34,
    explanation:
      '"Digital arrest" does not exist under Indian or international law. Police and courts never place citizens under arrest over phone or video calls.',
  },
  {
    id: 'safe-account',
    category: 'financial',
    pillar: 'money_demand',
    label: 'Safe / verification account transfer demand',
    patterns: [
      /\bsafe account\b/i,
      /\bverification account\b/i,
      /\bescrow account\b/i,
      /\brbi\s+(?:safe|verification|escrow|supervision|clearance)?\s*account\b/i,
      /\bsupervision account\b/i,
      /\bgovernment\s+(?:safe|verification|escrow)?\s*account\b/i,
      /\bcourt\s+(?:safe|verification|deposit)?\s*account\b/i,
      /\btreasury account\b/i,
      /\brefunded once cleared\b/i,
      /\brefundable (?:security )?deposit\b/i,
      /\btemporary (?:security )?transfer\b/i,
    ],
    weight: 30,
    explanation:
      'No government agency, court, or central bank ever asks citizens to transfer money to a "safe" or verification account to prove innocence.',
  },
  {
    id: 'remote-access',
    category: 'pii',
    pillar: 'remote_access',
    label: 'Remote access or screen-sharing request',
    patterns: [
      /\banydesk\b/i,
      /\bteamviewer\b/i,
      /\brustdesk\b/i,
      /\bquicksupport\b/i,
      /\bscreen share\b/i,
      /\bshare (?:your |the )?screen\b/i,
      /\bremote access\b/i,
      /\bremote control\b/i,
    ],
    weight: 28,
    explanation:
      'Remote desktop apps allow scammers to watch banking apps, capture OTPs, and silently transfer funds out of your accounts.',
  },
  {
    id: 'id-criminal-link',
    category: 'pii',
    pillar: 'id_criminal_link',
    label: 'Aadhaar or bank account linked to criminal activity',
    patterns: [
      /\b(?:aadhaar|aadhar|pan(?: card)?|passport|bank account|account|sim(?: card)?|phone number|id(?:entity)?)\b.{0,45}\b(?:linked|involved|used|misused|implicated|flagged|connected|found|traced|associated)\b.{0,45}\b(?:criminal|illegal|crime|fraud|scam|money laundering|laundering|narcotics|drugs|suspicious|terror|hawala|case|fir|offence|offense)\b/i,
      /\b(?:criminal|illegal|fraud|scam|money laundering|laundering|narcotics|drugs|suspicious)\b.{0,40}\b(?:aadhaar|aadhar|pan(?: card)?|passport|bank account|sim(?: card)?)\b/i,
      /\b(?:aadhaar|aadhar|pan(?: card)?|bank account)\b.{0,30}\b(?:compromised|blacklisted|flagged)\b/i,
      /\bsecret bank account\b/i,
      /\billegal bank account\b/i,
      /\bmultiple bank accounts\b/i,
    ],
    weight: 26,
    explanation:
      'Scammers claim your Aadhaar, PAN, passport, or bank account is tied to a major crime to cause panic and force immediate compliance.',
  },
  {
    id: 'payment-transfer',
    category: 'financial',
    pillar: 'money_demand',
    label: 'Immediate money transfer or security deposit demand',
    patterns: [
      /\b(?:transfer|send|pay|deposit|wire|shift|move)\b.{0,28}\b(?:money|funds|amount|cash|savings|balance|rs\.?|inr|rupees|\$|usd|£|security deposit|bail|deposit|fine|penalty|fee)\b/i,
      /\bsecurity deposit\b/i,
      /\bbail (?:deposit|money|amount|bond)\b/i,
      /\b(?:clearance|verification|processing|audit|settlement) fee\b/i,
      /\bpay\s+(?:immediately|right now|now|today|within|urgently)\b/i,
      /\bwire transfer\b/i,
      /\brtgs\b/i,
      /\bneft\b/i,
      /\bimps\b/i,
      /\bupi\b/i,
      /\bgift card\b/i,
      /\bcrypto(?:currency)?\b/i,
      /\bbitcoin\b/i,
    ],
    weight: 26,
    explanation:
      'Demanding urgent transfers, security deposits, or bail payments during a phone call is a primary hallmark of financial extortion scams.',
  },
  {
    id: 'arrest-warrant',
    category: 'coercion',
    pillar: 'arrest_legal',
    label: 'Threat of arrest or legal action',
    patterns: [
      /\barrest warrant\b/i,
      /\bwarrant (?:has been |is )?issued\b/i,
      /\bwarrant against\b/i,
      /\b(?:will be |going to be |get |facing )arrested\b/i,
      /\barrest you\b/i,
      /\bnon[- ]bailable\b/i,
      /\blegal action\b/i,
      /\bcriminal (?:case|charges|investigation|proceeding)/i,
      /\bcase (?:has been |is )?(?:registered|filed|lodged|booked)\b/i,
      /\bfir\b/i,
      /\bpolice custody\b/i,
      /\bcustody\b/i,
      /\b(?:sent to |go to |face )jail\b/i,
      /\bimprisonment\b/i,
      /\bdetained\b/i,
      /\bmoney laundering\b/i,
      /\bcourt order\b/i,
      /\bsummon(?:s|ed)?\b/i,
      /\bprosecution\b/i,
      /\bchargesheet\b/i,
      /\bheavy penalty\b/i,
    ],
    weight: 24,
    explanation:
      'Real arrest warrants and legal notices are served formally through due process — never announced via threatening phone calls to pressure payment.',
  },
  {
    id: 'secrecy',
    category: 'isolation',
    pillar: 'isolation_secrecy',
    label: 'Instruction to stay silent or avoid family',
    patterns: [
      /\bdo not tell (?:anyone|anybody|your family|family|friends|relatives|others)\b/i,
      /\bdon't tell (?:anyone|anybody|your family|family|friends|relatives|others)\b/i,
      /\bnot even your family\b/i,
      /\bwithout telling (?:anyone|your family|family)\b/i,
      /\bstay silent\b/i,
      /\bkeep (?:silent|quiet)\b/i,
      /\bkeep (?:this|it) (?:a )?(?:secret|confidential|private|between us)\b/i,
      /\bstrictly confidential\b/i,
      /\b(?:confidential|secret) (?:national security )?investigation\b/i,
      /\b(?:avoid|stop|do not|don't) (?:contacting|calling|informing|speaking to|talking to|discussing with)\b.{0,24}\b(?:anyone|anybody|family|friends|lawyer|police|bank|others)\b/i,
      /\bno (?:family|lawyer|counsel|contact)\b/i,
      /\block the door\b/i,
      /\bstay alone\b/i,
      /\bdo not leave (?:the room|your home|your house)\b/i,
      /\bnational security\b/i,
      /\bgag order\b/i,
      /\bdo not discuss\b/i,
      /\bdon't discuss\b/i,
    ],
    weight: 24,
    explanation:
      'Scammers order secrecy and isolate victims from family, friends, or lawyers so no one can point out the fraud or stop a transfer.',
  },
  {
    id: 'account-freeze',
    category: 'financial',
    pillar: 'account_freeze',
    label: 'Threat to freeze or seize bank accounts',
    patterns: [
      /\bfreeze (?:your|all|the|every)?\s*(?:bank )?accounts?\b/i,
      /\b(?:bank )?accounts? (?:will|may|would|shall|are going to|is going to) be (?:frozen|blocked|suspended|seized|locked|deactivated)\b/i,
      /\baccount(?:s)? (?:is|has been|have been) (?:frozen|blocked|suspended|seized|locked)\b/i,
      /\b(?:block|suspend|seize|lock|debit freeze) (?:your|all)?\s*(?:bank )?accounts?\b/i,
      /\bseize (?:your )?(?:assets|funds|property|money)\b/i,
      /\battach (?:your )?(?:assets|property|accounts?)\b/i,
      /\bhold your funds\b/i,
      /\bfreezing order\b/i,
    ],
    weight: 22,
    explanation:
      'Threats to freeze or seize all bank accounts unless you cooperate immediately are designed to trigger panic and bypass logical checks.',
  },
  {
    id: 'video-interrogation',
    category: 'coercion',
    pillar: 'video_pressure',
    label: 'Pressure to join suspicious video call',
    patterns: [
      /\bskype\b/i,
      /\bzoom\b/i,
      /\bwhatsapp video\b/i,
      /\bgoogle meet\b/i,
      /\bmicrosoft teams\b/i,
      /\bfacetime\b/i,
      /\bvideo call\b/i,
      /\bjoin (?:a |the |this )?video\b/i,
      /\bvideo (?:conference|verification|statement|interrogation|hearing|recording|custody|session)\b/i,
      /\bappear on video\b/i,
      /\b(?:online|virtual) (?:hearing|court|trial|interrogation|verification)\b/i,
      /\bkeep (?:your )?camera on\b/i,
      /\bturn on (?:your )?camera\b/i,
      /\b(?:do not|don't) (?:disconnect|hang up|end the call|cut the call)\b/i,
      /\bstay on (?:the line|the call|camera|video)\b/i,
    ],
    weight: 22,
    explanation:
      'Law enforcement and courts never interrogate citizens or hold trials over Skype, WhatsApp Video, Zoom, or continuous video calls.',
  },
  {
    id: 'kyc-phishing',
    category: 'pii',
    pillar: 'phishing_kyc',
    label: 'Phishing link or urgent KYC verification request',
    patterns: [
      /\bclick (?:this|the|below|on the) link\b/i,
      /\bclick here\b.{0,30}\b(?:verify|update|unblock|kyc|unlock|login|confirm)\b/i,
      /\b(?:update|complete|verify|submit)\b.{0,28}\bkyc\b/i,
      /\bkyc\s+(?:verification|update|expired|pending|incomplete|suspended)\b/i,
      /\bpan\s+kyc\b/i,
      /\bverify (?:your )?(?:bank )?account\b.{0,20}\b(?:link|online|now|immediately|today)\b/i,
    ],
    weight: 26,
    explanation:
      'Banks never send SMS, WhatsApp, or email links demanding urgent KYC updates. Clicking lookalike links steals your login credentials and card details.',
  },
  {
    id: 'otp-credential',
    category: 'financial',
    pillar: 'remote_access',
    label: 'OTP, PIN, or banking credential request',
    patterns: [
      /\b(?:share|read|give|send|enter|submit|provide|type|verify|tell|forward)\b.{0,36}\b(?:otp|one[- ]time password)\b/i,
      /\botp\b.{0,22}\b(?:to complete|to verify|to unblock|to update|to cancel|for verification|for refund)\b/i,
      /\bcvv\b/i,
      /\bupi pin\b/i,
      /\batm pin\b/i,
      /\bnet ?banking password\b/i,
      /\bdebit card number\b/i,
    ],
    weight: 24,
    explanation:
      'Never share or enter OTPs, PINs, CVVs, or banking passwords from a call or external link. No legitimate bank or official ever requests them.',
  },
  {
    id: 'authority-agency',
    category: 'authority',
    pillar: 'authority',
    label: 'Police, CBI, ED, or government impersonation',
    patterns: [
      /\bcbi\b/i,
      /\bcentral bureau\b/i,
      /\bpolice\b/i,
      /\bcrime branch\b/i,
      /\benforcement directorate\b/i,
      /\bed\s+(?:officer|official|department|case|notice|summon|office)\b/i,
      /\bfrom (?:the )?ed\b/i,
      /\bED\b/,
      /\bnarcotics\b/i,
      /\bncb\b/i,
      /\bincome tax\b/i,
      /\bgovernment (?:official|officer|department|agency|authority)\b/i,
      /\bministry\b/i,
      /\bsupreme court\b/i,
      /\bhigh court\b/i,
      /\bmagistrate\b/i,
      /\bjudge\b/i,
      /\bcommissioner\b/i,
      /\bcyber (?:cell|crime|police)\b/i,
      /\banti[- ]corruption\b/i,
      /\binspector\b/i,
      /\bsub[- ]inspector\b/i,
      /\bips officer\b/i,
      /\bdsp\b/i,
      /\bdetective\b/i,
      /\binterpol\b/i,
      /\bfbi\b/i,
      /\blaw enforcement\b/i,
      /\brbi\b/i,
      /\breserve bank\b/i,
      /\bspecial investigation\b/i,
    ],
    weight: 20,
    explanation:
      'Scammers impersonate police, CBI, ED, courts, RBI, or government officers to frighten victims into obeying without verifying.',
  },
  {
    id: 'courier-customs',
    category: 'authority',
    pillar: 'authority',
    label: 'Seized parcel / customs impersonation',
    patterns: [
      /\bfedex\b/i,
      /\bdhl\b/i,
      /\bblue dart\b/i,
      /\bcustoms\b/i,
      /\bparcel\b/i,
      /\bshipment.*intercepted\b/i,
      /\billegal passport/i,
      /\bcontraband\b/i,
    ],
    weight: 18,
    explanation:
      'Fake seized international parcels are one of the most common opening hooks leading into digital arrest scams.',
  },
  {
    id: 'telecom-threat',
    category: 'authority',
    pillar: 'authority',
    label: 'SIM / telecom disconnection threat',
    patterns: [
      /\btrai\b/i,
      /\bsim.*block/i,
      /\bnumber will be (?:disconnected|blocked|suspended|deactivated)\b/i,
      /\btelecom department\b/i,
      /\bdepartment of telecom/i,
    ],
    weight: 16,
    explanation:
      'Telecom regulators do not call individuals threatening immediate SIM disconnection or transfer callers directly to police.',
  },
  {
    id: 'pii-harvest',
    category: 'pii',
    label: 'Sensitive identity or account request',
    patterns: [
      /\baadhaar\b/i,
      /\baadhar\b/i,
      /\bpan card\b/i,
      /\bpassport number\b/i,
      /\bbank statement\b/i,
      /\bbank account details\b/i,
      /\baccount details\b/i,
      /\b(?:login|banking|card) details\b/i,
      /\baccount number\b/i,
      /\bsocial security\b/i,
      /\bvideo kyc\b/i,
    ],
    weight: 14,
    explanation:
      'Requests or claims citing personal ID documents and bank statements are used to make threats feel authentic and steal identity data.',
  },
  {
    id: 'urgency-pressure',
    category: 'coercion',
    label: 'Immediate deadline pressure',
    patterns: [
      /\bimmediately\b/i,
      /\bright now\b/i,
      /\bwithin \d+ (?:hour|minute|day)/i,
      /\burgent(?:ly)?\b/i,
      /\b(?:two|2) hours?\b/i,
      /\blast (?:warning|chance)\b/i,
      /\bfinal (?:warning|notice)\b/i,
      /\btoday itself\b/i,
    ],
    weight: 10,
    explanation:
      'Artificial deadlines rush decisions and stop you from checking with family members or calling an official helpline.',
  },
];

// Defensive reassurance lines (reduces false positives on legitimate bank alerts)
const SAFETY_REASSURANCE_PATTERNS = [
  /never share your otp/i,
  /do not share (?:your )?otp/i,
  /printed on the back of your/i,
  /visit your nearest branch/i,
];

export function analyzePhoneNumber(rawPhone: string, claim: string): NumberFlag[] {
  const cleaned = rawPhone.replace(/[^\d+]/g, '');
  if (!cleaned) return [];

  const flags: NumberFlag[] = [];
  const claimsAuthority = /cbi|police|court|customs|narcotics|rbi|ed|enforcement|trai|fedex|dhl|crime|gov|government|inspector/i.test(claim);

  if (cleaned.startsWith('+91') && /^\+91[6-9]\d{9}$/.test(cleaned) && claimsAuthority) {
    flags.push({
      label: 'Personal mobile format posing as authority',
      detail: 'Law enforcement, courts, and central agencies rarely initiate official investigations from +91 personal mobile numbers.',
      weight: 12,
    });
  } else if (/^[6-9]\d{9}$/.test(cleaned) && claimsAuthority) {
    flags.push({
      label: '10-digit mobile number claiming official status',
      detail: 'Verify the agency via its published landline or official government portal rather than calling back this mobile number.',
      weight: 10,
    });
  }

  if (cleaned.startsWith('+') && !cleaned.startsWith('+91') && /cbi|police|rbi|ed|trai|aadhaar|aadhar|pan|mumbai|delhi/i.test(claim)) {
    flags.push({
      label: 'International code for domestic agency claim',
      detail: 'Caller displays a foreign country code while claiming to represent a domestic agency or bank.',
      weight: 16,
    });
  }

  if (/^\+(?:92|44|1|855|95|84|62|63|234)/.test(cleaned) && !/1800/.test(cleaned) && claimsAuthority) {
    flags.push({
      label: 'Spoof-prone international / VoIP prefix',
      detail: 'Cross-border VoIP routing is commonly used by impersonation scam centers to hide caller origin.',
      weight: 10,
    });
  }

  if (/^00/.test(cleaned)) {
    flags.push({
      label: 'Double-zero international gateway prefix',
      detail: 'Numbers beginning with 00 often indicate spoofed overseas VoIP calls.',
      weight: 10,
    });
  }

  if (cleaned.replace(/\D/g, '').length < 7 && cleaned.replace(/\D/g, '').length > 0) {
    flags.push({
      label: 'Short or masked caller ID',
      detail: 'Short masked digits cannot be reliably traced back to a registered office.',
      weight: 6,
    });
  }

  return flags;
}

/**
 * CallShield Risk Scoring Bands:
 * - 0–25:   Low Risk
 * - 26–50:  Moderate Risk
 * - 51–75:  High Risk
 * - 76–100: Critical Risk
 */
export function getThreatLevel(score: number): ThreatLevel {
  if (score >= 76) return 'critical';
  if (score >= 51) return 'high';
  if (score >= 26) return 'moderate';
  return 'low';
}

export function getRecommendations(level: ThreatLevel, matched: MatchedSignal[]): string[] {
  const ids = new Set(matched.map((m) => m.id));
  const recs: string[] = [];

  if (level === 'critical' || level === 'high') {
    recs.push('Disconnect immediately and block the caller. You cannot be legally arrested for hanging up on a phone or video call.');
    recs.push('Do not transfer money, pay any security deposit, or share OTPs, PINs, or CVVs.');
    if (ids.has('video-interrogation')) {
      recs.push('Do not join any Skype, Zoom, or WhatsApp video call or leave your camera on for unknown callers.');
    }
    if (ids.has('secrecy')) {
      recs.push('Break isolation right away — call a trusted family member, friend, or lawyer to verify the situation.');
    }
    if (ids.has('remote-access')) {
      recs.push('Uninstall remote access tools (AnyDesk, TeamViewer, RustDesk) immediately and pause banking apps.');
    }
    if (ids.has('kyc-phishing')) {
      recs.push('Do not click any KYC or verification link from SMS, WhatsApp, or email — open your bank official app or visit a branch directly.');
    }
    if (ids.has('payment-transfer') || ids.has('safe-account') || ids.has('account-freeze')) {
      recs.push('If money was transferred or account details shared, contact your bank fraud desk immediately to freeze affected accounts.');
    }
    recs.push('Preserve screenshots, call logs, fake warrant PDFs, and transaction UTRs, then report to 1930 / cybercrime.gov.in (or your local cybercrime authority).');
  } else if (level === 'moderate') {
    recs.push('Pause before responding and do not share Aadhaar, PAN, bank details, or OTPs.');
    recs.push('Verify any claim independently using the official phone number printed on your card, bill, or official government website.');
    recs.push('Discuss the message with a family member or trusted contact if the caller creates urgency.');
    recs.push('Save the caller ID and screenshot the message in case they follow up with stronger threats.');
  } else {
    recs.push('No strong digital arrest scam indicators were detected in this message.');
    recs.push('Continue verifying unexpected financial, legal, or courier notices only through official published channels.');
    recs.push('Never share OTPs, PINs, banking passwords, or remote screen access with any caller.');
  }

  return recs;
}

export function analyzeCall(params: {
  phoneNumber: string;
  callerClaim: string;
  transcript: string;
}): CallAssessment {
  const text = `${params.callerClaim}\n${params.transcript}`.trim();
  const matchedSignals: MatchedSignal[] = [];
  const matchedPillars = new Set<CorePillar>();

  for (const rule of DETECTION_RULES) {
    let foundPhrase = '';
    for (const pattern of rule.patterns) {
      const match = text.match(pattern);
      if (match && match[0]) {
        foundPhrase = match[0];
        break;
      }
    }
    if (foundPhrase) {
      // Skip bare PII mention when criminal-link rule already matched
      if (
        rule.id === 'pii-harvest' &&
        matchedSignals.some((s) => s.id === 'id-criminal-link')
      ) {
        continue;
      }

      // Skip OTP/CVV rule when strictly inside a defensive "never share your OTP/CVV" notice
      if (
        rule.id === 'otp-credential' &&
        /(?:never|do not|don't)\s+(?:share|enter|give|disclose)\b/i.test(text) &&
        !/\b(?:share|read|give|send|enter|submit|provide|type|verify|tell|forward)\b.{0,36}\b(?:otp|one[- ]time password|cvv|pin)\b/i.test(
          text.replace(/(?:never|do not|don't)\s+(?:share|enter|give|disclose)[^.!\n]*/gi, '')
        )
      ) {
        continue;
      }

      matchedSignals.push({
        id: rule.id,
        category: rule.category,
        label: rule.label,
        phrase: foundPhrase,
        weight: rule.weight,
        explanation: rule.explanation,
      });

      if (rule.pillar) {
        matchedPillars.add(rule.pillar);
      }
    }
  }

  const numberFlags = analyzePhoneNumber(
    params.phoneNumber,
    `${params.callerClaim} ${params.transcript}`
  );

  let rawScore =
    matchedSignals.reduce((acc, s) => acc + s.weight, 0) +
    numberFlags.reduce((acc, f) => acc + f.weight, 0);

  const hasDigitalArrest = matchedSignals.some((s) => s.id === 'digital-arrest');
  const hasSafeAccount = matchedSignals.some((s) => s.id === 'safe-account');
  const hasHighRiskFlag = matchedSignals.some((s) =>
    [
      'digital-arrest',
      'safe-account',
      'remote-access',
      'id-criminal-link',
      'payment-transfer',
      'account-freeze',
      'secrecy',
      'arrest-warrant',
      'video-interrogation',
    ].includes(s.id)
  );

  // Compound pattern escalation when multiple serious digital arrest pillars appear together
  const pillarCount = matchedPillars.size;
  if (pillarCount >= 4) {
    const bonus = 24;
    rawScore = Math.max(rawScore + bonus, 88);
    matchedSignals.push({
      id: 'compound-pattern',
      category: 'coercion',
      label: 'Multiple digital arrest scam indicators combined',
      phrase: '',
      weight: bonus,
      explanation: `Detected ${pillarCount} independent high-severity warning categories together (a classic multi-stage digital arrest playbook). Escalated to Critical Risk.`,
    });
  } else if (pillarCount === 3) {
    const bonus = 18;
    rawScore = Math.max(rawScore + bonus, 78);
    matchedSignals.push({
      id: 'compound-pattern',
      category: 'coercion',
      label: 'Multiple digital arrest scam indicators combined',
      phrase: '',
      weight: bonus,
      explanation:
        'Three serious digital arrest warning signs appeared together (such as impersonation paired with legal threats, money demands, secrecy, or video calls). Escalated to Critical Risk.',
    });
  } else if (hasDigitalArrest && pillarCount >= 2) {
    rawScore = Math.max(rawScore + 12, 78);
  } else if (pillarCount === 2 && hasHighRiskFlag) {
    rawScore = Math.max(rawScore + 10, 62);
  } else if (hasDigitalArrest || hasSafeAccount) {
    rawScore = Math.max(rawScore, 58);
  }

  // Only apply legitimate reassurance reduction when no serious threat flags exist
  const hasReassurance = SAFETY_REASSURANCE_PATTERNS.some((p) => p.test(text));
  if (hasReassurance && !hasHighRiskFlag) {
    rawScore = Math.max(0, rawScore - 16);
  }

  const score = Math.min(100, Math.max(0, Math.round(rawScore)));
  const level = getThreatLevel(score);

  return {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: new Date().toISOString(),
    source: 'analyzer',
    phoneNumber: params.phoneNumber.trim() || 'Unknown number',
    callerClaim: params.callerClaim.trim() || 'Unspecified caller',
    transcript: params.transcript.trim(),
    score,
    level,
    matchedSignals: matchedSignals.sort((a, b) => b.weight - a.weight),
    numberFlags,
    recommendations: getRecommendations(level, matchedSignals),
    reported: false,
  };
}

export function formatAssessmentReport(a: CallAssessment): string {
  const dateStr = new Date(a.timestamp).toLocaleString();
  const lines = [
    'CALLSHIELD — SCAM ASSESSMENT SUMMARY',
    `Date: ${dateStr}`,
    `Threat Level: ${a.level.toUpperCase()} (${a.score}/100)`,
    `Caller Number: ${a.phoneNumber}`,
    `Claimed Identity: ${a.callerClaim}`,
    '',
    'Matched Red Flags:',
    ...(a.matchedSignals.length
      ? a.matchedSignals.map((s) =>
          s.phrase ? `- ${s.label} ("${s.phrase}")` : `- ${s.label}`
        )
      : ['- None detected']),
    ...(a.numberFlags.length
      ? ['', 'Caller Number Anomalies:', ...a.numberFlags.map((f) => `- ${f.label}: ${f.detail}`)]
      : []),
    '',
    'Excerpt / Notes:',
    a.transcript || 'No transcript provided.',
    '',
    'Recommended Action:',
    ...a.recommendations.map((r) => `- ${r}`),
  ];
  return lines.join('\n');
}

export function escapeCsvCell(value: string): string {
  const safe = value.replace(/"/g, '""');
  return `"${safe}"`;
}

export function exportAssessmentsCsv(items: CallAssessment[]): void {
  const headers = ['Date', 'Threat Level', 'Score', 'Phone Number', 'Claimed Identity', 'Matched Signals', 'Source', 'Reported', 'Transcript / Notes'];
  const rows = items.map((a) => [
    escapeCsvCell(new Date(a.timestamp).toISOString()),
    escapeCsvCell(a.level),
    String(a.score),
    escapeCsvCell(a.phoneNumber),
    escapeCsvCell(a.callerClaim),
    escapeCsvCell(a.matchedSignals.map((s) => s.label).join('; ')),
    escapeCsvCell(a.source),
    escapeCsvCell(a.reported ? 'Yes' : 'No'),
    escapeCsvCell(a.transcript.slice(0, 300)),
  ]);
  const csv = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `callshield-incident-log-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function formatIncidentReport(r: IncidentReport): string {
  const dateStr = new Date(r.incidentDate).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
  const lines = [
    'CALLSHIELD — INCIDENT REPORT',
    `Title: ${r.title}`,
    `Scam Type: ${r.scamType}`,
    `Risk Level: ${r.riskLevel.toUpperCase()}`,
    `Incident Date: ${dateStr}`,
    `Status: ${r.status.replace('_', ' ').toUpperCase()}`,
    `Reference: ${r.referenceNumber || 'None'}`,
    `Caller Number: ${r.phoneNumber}`,
    `Claimed Identity: ${r.callerClaim}`,
    `Reported To: ${r.reportedAgency || 'Not yet reported'}`,
    `Financial Loss: ${r.financialLossAmount > 0 ? `${r.currency} ${r.financialLossAmount.toLocaleString()}` : 'None reported'}`,
    '',
    'Description:',
    r.summary || 'No description provided.',
  ];
  return lines.join('\n');
}

export function exportIncidentReportsCsv(items: IncidentReport[]): void {
  const headers = [
    'Incident Date',
    'Title',
    'Scam Type',
    'Risk Level',
    'Status',
    'Reference Number',
    'Phone Number',
    'Claimed Identity',
    'Reported Agency',
    'Financial Loss',
    'Currency',
    'Description',
  ];
  const rows = items.map((r) => [
    escapeCsvCell(new Date(r.incidentDate).toISOString().slice(0, 10)),
    escapeCsvCell(r.title),
    escapeCsvCell(r.scamType),
    escapeCsvCell(r.riskLevel),
    escapeCsvCell(r.status),
    escapeCsvCell(r.referenceNumber),
    escapeCsvCell(r.phoneNumber),
    escapeCsvCell(r.callerClaim),
    escapeCsvCell(r.reportedAgency),
    String(r.financialLossAmount),
    escapeCsvCell(r.currency),
    escapeCsvCell(r.summary.slice(0, 500)),
  ]);
  const csv = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `callshield-incident-reports-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

