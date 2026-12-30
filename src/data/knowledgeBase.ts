import {
  CategoryMeta,
  EmergencyStep,
  HelplineEntry,
  SampleScenario,
  TacticEntry,
  TriageQuestion,
} from '../types/scam';

export const CATEGORY_META: Record<CategoryMeta['id'], CategoryMeta> = {
  authority: {
    id: 'authority',
    label: 'Authority Impersonation',
    shortLabel: 'Impersonation',
    description: 'Claims to represent police, courts, customs, tax agencies, or couriers.',
  },
  coercion: {
    id: 'coercion',
    label: 'Coercive Urgency & Arrest Threats',
    shortLabel: 'Urgency & Arrest',
    description: 'Uses arrest warrants, FIR threats, or continuous video surveillance.',
  },
  financial: {
    id: 'financial',
    label: 'Financial Extortion',
    shortLabel: 'Payment Demand',
    description: 'Demands transfers to "safe" verification accounts, bail deposits, or OTPs.',
  },
  isolation: {
    id: 'isolation',
    label: 'Isolation & Secrecy Tactics',
    shortLabel: 'Isolation',
    description: 'Pressures the caller to hide the call from family, lawyers, or bank staff.',
  },
  pii: {
    id: 'pii',
    label: 'Identity & Remote Access Harvesting',
    shortLabel: 'ID & Remote Access',
    description: 'Requests government IDs, bank balances, screen sharing, or video KYC.',
  },
  number: {
    id: 'number',
    label: 'Caller Number Anomalies',
    shortLabel: 'Number Risk',
    description: 'Suspicious international prefixes, mobile numbers posing as official offices, or VoIP patterns.',
  },
};

export const SAMPLE_SCENARIOS: SampleScenario[] = [
  {
    id: 'cbi-money-laundering',
    title: 'Fake CBI Arrest Call',
    subtitle: 'Money laundering accusation & video custody',
    phoneNumber: '+91 98201 44120',
    callerClaim: 'CBI / Mumbai Crime Branch',
    transcript:
      'This is Inspector Sharma from Mumbai Crime Branch and CBI. An arrest warrant has been issued in your name for money laundering linked to your Aadhaar card. You are now under digital arrest. Do not disconnect this Skype video call and do not tell anyone, not even your family, because this is a confidential national security investigation. To clear your name, transfer Rs 2,50,000 immediately to the RBI safe account for verification. It will be refunded once cleared.',
  },
  {
    id: 'customs-parcel',
    title: 'Illegal Parcel & Customs',
    subtitle: 'FedEx seizure & narcotics threat',
    phoneNumber: '+1 844 509 2219',
    callerClaim: 'FedEx Customs / Narcotics Bureau',
    transcript:
      'Your FedEx parcel heading to Taiwan was intercepted by Customs with illegal passports and narcotics inside. Your phone number and PAN card are linked to this FIR. Stay on the line for urgent video statement verification with the Narcotics officer. Install AnyDesk so our team can inspect your banking app and verify your source of funds before we freeze your bank accounts.',
  },
  {
    id: 'legit-bank-alert',
    title: 'Standard Bank Fraud Notice',
    subtitle: 'Benign alert with no coercive demands',
    phoneNumber: '1800 102 4400',
    callerClaim: 'Bank Fraud Monitoring',
    transcript:
      'Automated notice: A card transaction of Rs 1,240 was declined at an online merchant. If you did not attempt this payment, please call the toll-free number printed on the back of your debit card or visit your nearest branch. Never share your OTP, PIN, or CVV with anyone.',
  },
];

export const TRIAGE_QUESTIONS: TriageQuestion[] = [
  {
    id: 'q-authority',
    question: 'Does the caller claim to be from Police, CBI, Customs, Court, ED, or Narcotics?',
    detail: 'They may show a uniform, ID badge, or official-looking background on video.',
    legalFact: 'Real law enforcement agencies do not conduct arrests, trials, or interrogations over WhatsApp, Skype, or Zoom.',
    weight: 20,
    category: 'authority',
  },
  {
    id: 'q-stay-on-call',
    question: 'Are they ordering you to stay on the call or calling it "digital arrest"?',
    detail: 'They insist you remain visible on camera until the matter is resolved.',
    legalFact: '"Digital arrest" does not exist under Indian or international law. You are legally free to hang up at any time.',
    weight: 24,
    category: 'coercion',
  },
  {
    id: 'q-secrecy',
    question: 'Did they warn you not to tell family, friends, a lawyer, or bank staff?',
    detail: 'Usually framed as a "secret national security investigation" or gag order.',
    legalFact: 'Legitimate investigations guarantee your right to legal counsel and family notification.',
    weight: 18,
    category: 'isolation',
  },
  {
    id: 'q-money',
    question: 'Are they asking you to move money to a "safe", "RBI", or "verification" account?',
    detail: 'Sometimes disguised as refundable bail, security clearance, or tax deposit.',
    legalFact: 'No government agency, court, or central bank ever requests money transfers to verify innocence.',
    weight: 26,
    category: 'financial',
  },
  {
    id: 'q-remote',
    question: 'Did they ask you to share your screen or install AnyDesk, TeamViewer, or similar apps?',
    detail: 'Used to silently observe banking apps, steal OTPs, or drain funds.',
    legalFact: 'Officials never need remote access to your phone or computer to verify bank statements.',
    weight: 22,
    category: 'pii',
  },
  {
    id: 'q-urgency',
    question: 'Are they threatening immediate arrest, SIM disconnection, or account freeze within hours?',
    detail: 'Constant countdown pressure designed to stop you from verifying independently.',
    legalFact: 'Urgent deadlines paired with phone demands are a classic psychological pressure tactic used by scammers.',
    weight: 14,
    category: 'coercion',
  },
];

export const EMERGENCY_STEPS: EmergencyStep[] = [
  {
    id: 'step-hangup',
    order: '01',
    title: 'Disconnect the call and block the number',
    description: 'End the voice or video call immediately without warning or arguing. You cannot be arrested for hanging up.',
    priority: 'Immediate',
  },
  {
    id: 'step-no-transfer',
    order: '02',
    title: 'Halt any pending money transfers or OTP sharing',
    description: 'Do not send funds to any "verification" account, close banking apps, and never read aloud an OTP or PIN.',
    priority: 'Immediate',
  },
  {
    id: 'step-remote-apps',
    order: '03',
    title: 'Remove remote access apps and turn off Wi-Fi/mobile data briefly',
    description: 'If you installed AnyDesk, TeamViewer, RustDesk, or QuickSupport, uninstall it right away before re-opening financial apps.',
    priority: 'Immediate',
  },
  {
    id: 'step-bank',
    order: '04',
    title: 'Call your bank fraud helpline if any funds moved',
    description: 'Dial the official number on the back of your card to freeze affected accounts, UPI IDs, or cards during the golden hour.',
    priority: 'First 15 min',
  },
  {
    id: 'step-evidence',
    order: '05',
    title: 'Preserve all screenshots and transaction receipts',
    description: 'Save call logs, phone numbers, WhatsApp/Skype usernames, fake warrant PDFs, bank account numbers, and UPI UTR references.',
    priority: 'First 15 min',
  },
  {
    id: 'step-report',
    order: '06',
    title: 'File an official cybercrime report and alert a trusted contact',
    description: 'Report immediately to your national cybercrime portal (1930 / cybercrime.gov.in in India) and inform a family member so you are not isolated.',
    priority: 'Follow-up',
  },
];

export const HELPLINES: HelplineEntry[] = [
  {
    region: 'India',
    agency: 'National Cyber Crime Reporting Portal',
    number: '1930',
    portalLabel: 'cybercrime.gov.in',
    portalUrl: 'https://cybercrime.gov.in',
    coverage: '24/7 financial fraud freeze & online complaint',
  },
  {
    region: 'India',
    agency: 'DoT Chakshu Suspected Fraud Comms',
    number: '1800 11 4000',
    portalLabel: 'sancharsaathi.gov.in',
    portalUrl: 'https://sancharsaathi.gov.in',
    coverage: 'Report impersonation calls, SMS & WhatsApp numbers',
  },
  {
    region: 'United States',
    agency: 'FTC ReportFraud & FBI IC3',
    number: '1-877-382-4357',
    portalLabel: 'reportfraud.ftc.gov',
    portalUrl: 'https://reportfraud.ftc.gov',
    coverage: 'Government impersonation & wire fraud reporting',
  },
  {
    region: 'United Kingdom',
    agency: 'Action Fraud',
    number: '0300 123 2040',
    portalLabel: 'actionfraud.police.uk',
    portalUrl: 'https://www.actionfraud.police.uk',
    coverage: 'National fraud and cybercrime reporting centre',
  },
  {
    region: 'Singapore',
    agency: 'ScamShield Helpline',
    number: '1799',
    portalLabel: 'scamshield.gov.sg',
    portalUrl: 'https://www.scamshield.gov.sg',
    coverage: 'Verify suspicious calls, messages & impersonation claims',
  },
];

export const TACTIC_LIBRARY: TacticEntry[] = [
  {
    id: 'digital-arrest-scams',
    number: '01',
    title: 'Digital Arrest Scams',
    shortTitle: 'Digital Arrest',
    category: 'Digital Arrest',
    stage: 'Fear & Isolation',
    riskLevel: 'critical',
    impersonatedBody: 'CBI, Enforcement Directorate, Cyber Crime Branch, Supreme Court',
    summary:
      'Scammers trap victims on continuous video calls while claiming an arrest warrant has been issued, isolating them from family until they transfer savings to a fake "verification" account.',
    howItWorks: [
      'The call opens with an urgent accusation that your Aadhaar, phone number, or bank account is linked to money laundering, narcotics, or a serious criminal case.',
      'Callers move you to Skype, WhatsApp, or Zoom video showing staged police uniforms, official-looking backdrops, and forged arrest warrants or court PDFs.',
      'They declare you under "digital arrest," forbid you from ending the call, and warn you not to tell family, friends, lawyers, or bank staff.',
      'After hours of intimidation, they demand you liquidate fixed deposits or transfer funds to an "RBI safe account" or "court escrow" for clearance.',
    ],
    warningSigns: [
      'Uses the phrase "digital arrest" or demands you stay visible on a video call continuously.',
      'Claims an arrest warrant or FIR is linked to your Aadhaar, PAN, or passport without prior written notice.',
      'Orders strict secrecy and warns against contacting family, a lawyer, or your local police station.',
      'Threatens to freeze your bank accounts or seize assets unless you transfer funds immediately.',
      'Sends forged PDF warrants, ID badges, or court seals via WhatsApp or email.',
      'Insists that funds moved for "verification" or "security deposit" will be refunded after audit.',
    ],
    exampleMessages: [
      {
        channel: 'Video Call',
        label: 'Staged CBI digital custody threat',
        senderExample: '+91 98201 44120 · Unknown mobile',
        message:
          'This is Inspector Sharma from Mumbai Crime Branch and CBI. An arrest warrant has been issued in your name for money laundering linked to your Aadhaar card. You are now under digital arrest. Do not disconnect this Skype video call and do not tell anyone, not even your family. Transfer Rs 2,50,000 immediately to the RBI safe account for verification.',
      },
      {
        channel: 'WhatsApp / SMS',
        label: 'Forged warrant follow-up notice',
        senderExample: '+91 81042 99310 · WhatsApp Business',
        message:
          'URGENT LEGAL NOTICE: Your name appears in Enforcement Directorate Case #ED/2026/8841. Join the mandatory video verification room within 30 minutes to avoid immediate field arrest and freezing of all linked bank accounts.',
      },
    ],
    protectionTips: [
      'Remember that "digital arrest" does not exist under Indian or international law — you are always free to hang up.',
      'Never stay on a video call with someone demanding silence or secrecy from your family.',
      'Enable spam filtering and avoid answering unexpected international or unknown video calls.',
      'Set a family code word so relatives immediately recognize when to verify a sudden panic call in person.',
      'Never transfer money to prove your innocence or "clear" a police or central bank audit.',
    ],
    ifTargetedActions: [
      'Disconnect the call and block the caller immediately — do not argue or ask for proof.',
      'Call a trusted family member right away so you break the isolation loop.',
      'Preserve screenshots of the phone number, video call profile, forged PDFs, and chat history.',
      'If any money was transferred, contact your bank fraud desk immediately and dial 1930 to freeze funds during the golden hour.',
      'File a formal report at cybercrime.gov.in (or your national cybercrime portal) and log the incident inside CallShield.',
    ],
    typicalScript:
      '"Your Aadhaar card was used to open a secret bank account linked to a Rs 2 crore laundering case. Stay on video until the judge grants digital bail clearance."',
    psychologicalHook: 'Shock, fear of public shame, and relentless authority pressure that prevents pausing to think.',
    legalReality: 'Courts and investigative agencies never issue arrests, conduct hearings, or grant bail over video call apps.',
    counterMove: 'Hang up immediately, verify independently with your local police station, and alert a trusted contact.',
  },
  {
    id: 'fake-police-government-impersonation',
    number: '02',
    title: 'Fake Police and Government Officer Impersonation',
    shortTitle: 'Police & Gov Impersonation',
    category: 'Impersonation',
    stage: 'Fear & Isolation',
    riskLevel: 'critical',
    impersonatedBody: 'Local Police, CBI, ED, TRAI, Department of Telecommunications, Income Tax',
    summary:
      'Fraudsters pose as uniformed officers, telecom regulators, or tax officials to intimidate targets with fake FIRs, mass SIM disconnections, or unpaid legal penalties.',
    howItWorks: [
      'The scam starts with an automated IVR call or direct message claiming to be from Police, TRAI, Customs, or the Income Tax Department.',
      'They cite partial personal details (such as your city, mobile number, or name) to create instant credibility and panic.',
      'Callers escalate you to a "senior officer" who displays a fake badge, letterhead, or government emblem to establish authority.',
      'You are pressured to settle a fake penalty, share ID documents, or verify bank details over the phone to prevent legal action or SIM deactivation.',
    ],
    warningSigns: [
      'Claims from a personal mobile number or VoIP prefix to represent a government department or police station.',
      'Automated prompt saying "Press 1" or "Press 9" to speak directly with a cyber police or customs officer.',
      'Threatens mass SIM card disconnection within 2 hours due to illegal advertising or misused KYC.',
      'Pressures you to pay fines or bail instantly via UPI, gift cards, or wire transfer to avoid an FIR.',
      'Demands photos of your Aadhaar card, PAN card, or passport over WhatsApp or email.',
      'Refuses to provide a verifiable station number or gets angry when you say you will visit in person.',
    ],
    exampleMessages: [
      {
        channel: 'Phone Call',
        label: 'TRAI SIM disconnection pretext',
        senderExample: '+1 844 712 0091 · Automated IVR',
        message:
          'This is an official alert from the Telecom Regulatory Authority. All mobile numbers registered to your Aadhaar will be blocked in 2 hours due to illegal activity complaints. Press 1 immediately to speak with our cyber police verification officer.',
      },
      {
        channel: 'WhatsApp / SMS',
        label: 'Fake tax / police penalty notice',
        senderExample: '+91 70931 55204 · Unverified sender',
        message:
          'Final Warning from Cyber Crime Cell: An unpaid compliance penalty of Rs 48,500 is pending against your PAN card. Pay today via the verification link or local police will visit your registered address.',
      },
    ],
    protectionTips: [
      'Real agencies send formal written notices by registered post or official .gov portals — never threats via WhatsApp.',
      'Never press digits on suspicious automated IVR calls that threaten arrest or SIM blocking.',
      'Verify any caller by hanging up and calling the official helpline listed on a government website you look up yourself.',
      'Keep Aadhaar, PAN, and passport copies off public messaging apps unless verified in person.',
      'Use official portals like sancharsaathi.gov.in to check which mobile numbers are registered in your name.',
    ],
    ifTargetedActions: [
      'Hang up without sharing any personal IDs, OTPs, or payment details.',
      'Report suspected impersonation numbers on DoT Chakshu (sancharsaathi.gov.in) and block the sender.',
      'If you shared ID documents, place a fraud alert with your bank and monitor credit reports for unauthorized accounts.',
      'If money was sent, call 1930 and your bank immediately with transaction reference numbers.',
      'Save call logs and forged notices in your CallShield Incident Log for official follow-up.',
    ],
    typicalScript:
      '"All mobile numbers registered to your Aadhaar will be blocked in 2 hours. Speak with our cyber police verification officer now."',
    psychologicalHook: 'Authority compliance paired with fear of losing access to essential phone and banking services.',
    legalReality: 'Police and telecom regulators do not threaten instant arrests or route citizens from IVR lines to police officers.',
    counterMove: 'Hang up and independently contact the official agency website, local station, or telecom store.',
  },
  {
    id: 'bank-kyc-phishing',
    number: '03',
    title: 'Bank KYC Phishing',
    shortTitle: 'Bank KYC Phishing',
    category: 'Banking & KYC',
    stage: 'Opening Hook',
    riskLevel: 'high',
    impersonatedBody: 'Public & Private Sector Banks, Credit Card Desks, UPI Wallet Providers',
    summary:
      'Attackers send urgent SMS messages, emails, or WhatsApp alerts claiming your bank account or card is suspended unless you immediately update KYC through a lookalike link.',
    howItWorks: [
      'Scammers blast mass SMS, email, or WhatsApp messages warning that your bank account, net banking, or PAN KYC expires today.',
      'The message contains a shortened or lookalike URL mimicking a legitimate bank login page.',
      'Entering your customer ID, password, card details, or date of birth sends credentials directly to the attackers.',
      'In parallel, they trigger real login or transfer attempts and call you posing as support to harvest the verification OTP.',
    ],
    warningSigns: [
      'Shortened links (bit.ly, tinyurl) or misspelled domains instead of your bank official web address.',
      'Urgent countdowns claiming your account or debit card will be blocked by midnight or within 24 hours.',
      'Messages sent from personal 10-digit mobile numbers instead of verified bank sender IDs.',
      'Web forms asking for debit card CVV, ATM PIN, full net-banking password, and OTP on the same screen.',
      'Generic greetings like "Dear Customer" with spelling or grammar mistakes.',
      'Attachments ending in .apk, .zip, or executable formats disguised as "KYC Update Form."',
    ],
    exampleMessages: [
      {
        channel: 'WhatsApp / SMS',
        label: 'Account suspension phishing link',
        senderExample: '+91 93412 08841 · Personal mobile',
        message:
          'Dear Customer, your bank account will be blocked today because your PAN KYC is incomplete. Update immediately to avoid account freeze: https://kyc-bank-verify-update.example/login',
      },
      {
        channel: 'Email',
        label: 'Fake credit card KYC expiry email',
        senderExample: 'alerts@secure-card-kyc-notice.example',
        message:
          'Mandatory Security Action: Confirm your registered mobile number, card expiry date, CVV, and net banking password within 2 hours to restore reward points and keep your card active.',
      },
    ],
    protectionTips: [
      'Never click KYC, PAN update, or account-unblock links received via SMS, WhatsApp, or email.',
      'Always open your bank official mobile app directly or type its verified web address manually.',
      'Complete KYC updates only through your bank official branch or in-app verified workflow.',
      'Turn on instant SMS and email transaction alerts for every bank account and credit card.',
      'Inspect email sender domains carefully before replying or opening attachments.',
    ],
    ifTargetedActions: [
      'Do not enter further details and close the phishing page immediately.',
      'If you entered credentials, immediately change your net-banking and email passwords from a clean device.',
      'Call the official customer care number printed on the back of your bank card to temporarily lock online banking.',
      'Report the phishing URL and sender number to your bank fraud desk and cybercrime.gov.in.',
      'Monitor bank statements closely for the next 30 days and document the attempt in CallShield.',
    ],
    typicalScript:
      '"Your bank KYC expires tonight. Click this link and confirm your PAN, card CVV, and login password to keep your account active."',
    psychologicalHook: 'Sudden fear of losing access to your own salary, savings, or active debit card.',
    legalReality: 'Banks never ask customers to submit passwords, CVVs, or PINs through links sent in SMS or WhatsApp.',
    counterMove: 'Ignore the link and check account status only inside your bank official app or at a branch.',
  },
  {
    id: 'otp-banking-fraud',
    number: '04',
    title: 'OTP and Banking Fraud',
    shortTitle: 'OTP & Banking Fraud',
    category: 'Banking & KYC',
    stage: 'Payment Demand',
    riskLevel: 'high',
    impersonatedBody: 'Bank Fraud Desk, Payment Gateways, Electricity/Utility Billing, Marketplace Buyers',
    summary:
      'Fraudsters trick targets into reading aloud one-time passwords (OTPs), approving unexpected UPI collect requests, or authorizing fake refunds that actually drain funds.',
    howItWorks: [
      'The caller claims there is a suspicious transaction, pending refund, cashback reward, or billing mistake requiring immediate reversal.',
      'While keeping you talking on the line, they initiate a real card purchase, UPI transfer, or SIM login in the background.',
      'They ask you to read the 6-digit "cancellation code" (actually your OTP) or enter your UPI PIN to "receive" a refund.',
      'Once shared or approved, money leaves your account instantaneously and the caller disconnects.',
    ],
    warningSigns: [
      'Anyone asking for an OTP, ATM PIN, UPI PIN, or card CVV to "cancel" a charge or process a refund.',
      'Claiming you must enter your UPI PIN to receive money into your account.',
      'Unexpected UPI collect requests popping up while you are on a call with an unknown sender.',
      'High-pressure urgency saying a large charge will clear in 30 seconds unless you read back a code.',
      'Offers of unusually large cashback, lottery prizes, or instant refunds for unrequested items.',
      'Phone abruptly loses mobile signal after suspicious OTP messages (possible SIM swap attempt).',
    ],
    exampleMessages: [
      {
        channel: 'Phone Call',
        label: 'Fake refund / cancellation OTP call',
        senderExample: '+91 96118 33092 · Unknown caller',
        message:
          'Hello, calling from Bank Card Fraud Desk. A charge of Rs 49,900 was initiated on your card. To block and refund it right now, please read out the 6-digit cancellation OTP we just sent to your phone.',
      },
      {
        channel: 'WhatsApp / SMS',
        label: 'UPI PIN refund deception',
        senderExample: 'Marketplace buyer · Unknown number',
        message:
          'I have sent Rs 12,000 for your listing. Open your UPI app, tap Accept on the request, and enter your UPI PIN to credit the amount directly into your bank account.',
      },
    ],
    protectionTips: [
      'Remember the golden rule: you never need to enter a UPI PIN or share an OTP to receive money.',
      'Treat every OTP like your ATM PIN — never read it aloud or forward screenshots to anyone.',
      'Disable international and unused high-limit online card transactions inside your banking app.',
      'Set lower daily UPI and net-banking transfer limits for everyday accounts.',
      'Add a SIM PIN/lock with your telecom provider to protect against unauthorized SIM swap attempts.',
    ],
    ifTargetedActions: [
      'Hang up immediately and decline any pending UPI collect requests.',
      'If you shared an OTP or entered a PIN, call your bank emergency block line immediately to freeze cards and UPI IDs.',
      'Report unauthorized transactions to 1930 (India) or your national fraud helpline within minutes to improve recovery chances.',
      'Take screenshots of SMS alerts, transaction UTR IDs, and the caller number.',
      'Change your banking password and UPI PIN after securing the account.',
    ],
    typicalScript:
      '"To reverse the unauthorized transaction right now, read back the 6-digit cancellation code sent to your mobile."',
    psychologicalHook: 'Urgent relief-seeking: victims share the OTP believing they are stopping a theft rather than approving it.',
    legalReality: 'No bank, merchant, or government office ever needs your OTP or UPI PIN to cancel a payment or send a refund.',
    counterMove: 'Hang up immediately and dial only the toll-free number printed on the back of your physical bank card.',
  },
  {
    id: 'fake-courier-delivery-scams',
    number: '05',
    title: 'Fake Courier and Delivery Scams',
    shortTitle: 'Courier & Delivery',
    category: 'Courier & Delivery',
    stage: 'Opening Hook',
    riskLevel: 'high',
    impersonatedBody: 'FedEx, DHL, Blue Dart, India Post, Customs Department, Narcotics Bureau',
    summary:
      'Scammers claim an international parcel in your name was seized with illegal contraband, or send fake "failed delivery" links asking for small re-delivery fees to steal card data.',
    howItWorks: [
      'Variant A (Contraband call): An automated IVR warns that a parcel you supposedly sent contains illegal passports, drugs, or credit cards and connects you directly to fake customs/police.',
      'Variant B (Re-delivery SMS): A text claims a delivery failed due to an incomplete address and asks for a tiny fee (e.g., Rs 10–Rs 50) via an external link.',
      'Paying the small fee or entering address data captures your full debit/credit card credentials for large unauthorized charges.',
      'In contraband calls, scammers use the seized parcel pretext to escalate directly into a full Digital Arrest scam.',
    ],
    warningSigns: [
      'Automated call claiming a parcel you never booked was stopped by customs with illegal contents.',
      'A courier representative offering to connect you straight to narcotics, police, or CBI on the same call.',
      'SMS from an unknown personal number asking for a small "redelivery fee" or address update.',
      'Fake tracking links that do not match the official carrier domain (e.g., fedex.com, dhl.com, indiapost.gov.in).',
      'Threats that your ID will be blacklisted or an FIR filed within hours if you disconnect.',
      'Demands for PAN/Aadhaar numbers to "disprove ownership" of the parcel.',
    ],
    exampleMessages: [
      {
        channel: 'Phone Call',
        label: 'Seized FedEx customs parcel hook',
        senderExample: '+1 844 509 2219 · International / VoIP',
        message:
          'Your FedEx parcel heading to Taiwan was intercepted by Customs with illegal passports and narcotics inside. Your phone number and PAN card are linked to this shipment. Press 1 to speak with a Narcotics officer for urgent video statement verification.',
      },
      {
        channel: 'WhatsApp / SMS',
        label: 'Fake India Post address update fee',
        senderExample: '+91 88760 21409 · Unknown SMS',
        message:
          'India Post: Your package could not be delivered due to incomplete address. Update your address and pay Rs 25 redelivery fee within 12 hours or parcel will be returned: https://post-track-reschedule.example',
      },
    ],
    protectionTips: [
      'Never press 1 to transfer from an automated courier alert to "police" or "customs."',
      'Verify any delivery directly inside the shopping app or official courier website using your real tracking number.',
      'Never enter card details on a link asking for a tiny Rs 5–Rs 50 redelivery fee.',
      'Be skeptical of messages claiming parcels from countries you have no connection to.',
      'Keep track of expected orders so unexpected courier alerts stand out immediately.',
    ],
    ifTargetedActions: [
      'End the call or delete the SMS without clicking links or confirming personal IDs.',
      'If you entered card details for a fake delivery fee, block the card immediately through your bank app.',
      'Check your recent bank statements for unauthorized merchant charges or international debits.',
      'Report spoofed courier numbers to the carrier official support and DoT Chakshu (sancharsaathi.gov.in).',
      'Log the tracking pretext and sender number inside CallShield Incident Log.',
    ],
    typicalScript:
      '"Press 1 to speak to a customs clearance officer. Your shipment from Mumbai to Taiwan contained illegal substances linked to your phone number."',
    psychologicalHook: 'Surprise and curiosity ("what parcel?") mixed with instant panic over serious criminal accusations.',
    legalReality: 'Courier companies never transfer customer calls directly to narcotics or law enforcement officers on video.',
    counterMove: 'Hang up and check tracking only on the official carrier website using a number from your real order email.',
  },
  {
    id: 'investment-scams',
    number: '06',
    title: 'Investment Scams',
    shortTitle: 'Investment Scams',
    category: 'Investment',
    stage: 'Payment Demand',
    riskLevel: 'high',
    impersonatedBody: 'Fake Institutional Brokers, Celebrity Advisors, Crypto Platforms, IPO Allocation Groups',
    summary:
      'Operators lure victims through WhatsApp or Telegram "VIP trading groups" promising guaranteed high returns, showing fake dashboard profits until victims cannot withdraw funds.',
    howItWorks: [
      'Social media ads or unsolicited WhatsApp/Telegram invites promote "insider stock tips," pre-IPO allotments, or automated crypto trading.',
      'Inside the group, fake member accounts post edited profit screenshots and praise a "professor" or "institutional advisor."',
      'Victims are instructed to download a rogue trading app that displays simulated gains and may even allow a tiny initial withdrawal to build trust.',
      'When victims deposit larger amounts and try to withdraw, the platform demands extra "taxes," "release fees," or "margin top-ups" before disappearing.',
    ],
    warningSigns: [
      'Promises of guaranteed, risk-free, or unusually high daily/weekly returns (e.g., 5%–20% weekly).',
      'Added to unsolicited WhatsApp or Telegram "VIP Stock" or "IPO Block Trade" groups without consent.',
      'Asked to install trading apps via APK links or outside verified app stores.',
      'Instructions to deposit investment money into rotating personal or unrelated corporate bank accounts.',
      'Fake withdrawal blocks requiring upfront "tax clearance," "commission," or "anti-money-laundering" deposits.',
      'Pressure to act immediately before an "exclusive allocation window" closes.',
    ],
    exampleMessages: [
      {
        channel: 'WhatsApp / SMS',
        label: 'VIP stock & IPO trading group invite',
        senderExample: 'VIP Institutional Wealth Group #14',
        message:
          'Welcome to VIP Trading Academy. Our chief analyst delivers guaranteed 18% weekly returns through institutional IPO block trades. Download our private trading app today and transfer a minimum of Rs 50,000 to lock your slot.',
      },
      {
        channel: 'WhatsApp / SMS',
        label: 'Withdrawal tax extortion follow-up',
        senderExample: 'Platform Support · Unknown number',
        message:
          'Congratulations! Your profit balance is Rs 4,82,000. To release your withdrawal, deposit 20% advance capital gains tax (Rs 96,400) to the assigned clearing account within 24 hours.',
      },
    ],
    protectionTips: [
      'Verify any broker or investment advisor directly on the official regulator registry (e.g., SEBI in India, SEC in the US).',
      'Remember that legitimate equity or crypto returns are never guaranteed or risk-free.',
      'Exit and report unsolicited WhatsApp or Telegram investment groups immediately.',
      'Never transfer investment capital to personal bank accounts or rotating UPI handles.',
      'Disable "Add me to groups" for unknown contacts inside WhatsApp privacy settings.',
    ],
    ifTargetedActions: [
      'Stop sending any further deposits, "taxes," or "unlock fees" immediately — recovery fees are always secondary scams.',
      'Collect screenshots of the group messages, bank transfer receipts, UPI UTRs, wallet addresses, and app URLs.',
      'Call 1930 and submit a financial fraud complaint at cybercrime.gov.in as soon as possible.',
      'Notify your bank immediately to flag the beneficiary accounts used for transfers.',
      'Be wary of anyone contacting you later claiming they can "hack back" or recover lost funds for a fee.',
    ],
    typicalScript:
      '"Your profit is ready to withdraw — simply deposit a 20% tax clearance fee to our clearing account to unlock your balance."',
    psychologicalHook: 'Social proof from fake group members paired with greed, early fabricated wins, and sunk-cost fear.',
    legalReality: 'Regulated brokers never operate through secret WhatsApp groups or demand upfront tax deposits to release funds.',
    counterMove: 'Verify broker registration on official regulator portals and never send "unlock fees" to recover deposits.',
  },
  {
    id: 'screen-sharing-remote-access-scams',
    number: '07',
    title: 'Screen Sharing and Remote Access Scams',
    shortTitle: 'Screen Sharing & Remote',
    category: 'Remote Access',
    stage: 'Remote Access',
    riskLevel: 'critical',
    impersonatedBody: 'Bank Technical Support, Cyber Cell Desk, ISP Technicians, Telecom Support',
    summary:
      'Callers persuade victims to install remote control apps or share their live screen so they can silently capture banking logins, intercept OTPs, and authorize transfers.',
    howItWorks: [
      'The caller poses as bank support, cyber police, or an app technician offering to fix a blocked account, refund issue, or "malware infection."',
      'They guide you step-by-step to install legitimate remote desktop tools like AnyDesk, TeamViewer, RustDesk, or QuickSupport — or ask you to share your screen on WhatsApp.',
      'Once connected, they ask you to open your banking app or make a tiny Rs 1 "verification" payment while recording every tap and keystroke.',
      'They observe incoming OTP notifications, change account settings, or take remote control to drain funds immediately.',
    ],
    warningSigns: [
      'Requests to install AnyDesk, TeamViewer, RustDesk, QuickSupport, or any unfamiliar APK file.',
      'Asking you to read aloud a 9-digit remote access code or press "Allow" on screen-control permissions.',
      'Asking you to share your screen on WhatsApp or Zoom while opening a banking or UPI app.',
      'Instructing you to send a small Rs 1 or Rs 10 "test payment" while screen sharing is active.',
      'Caller claims your phone is infected and only their technician can clean it remotely.',
      'Unexplained cursor movements, sudden blank screens, or new apps appearing during a call.',
    ],
    exampleMessages: [
      {
        channel: 'Phone Call',
        label: 'Cyber cell remote inspection trap',
        senderExample: '+91 90441 72650 · Mobile number',
        message:
          'Download AnyDesk from the Play Store and read out the 9-digit address so our cyber cell technician can scan your phone for suspicious transactions and clear your bank freeze before we register a case.',
      },
      {
        channel: 'WhatsApp / SMS',
        label: 'Customer support screen-share lure',
        senderExample: '+91 79820 11438 · Fake support desk',
        message:
          'To complete your failed card refund instantly, tap the video icon, switch on Share Screen, and open your banking app so our executive can guide you through verification.',
      },
    ],
    protectionTips: [
      'Never install remote access apps at the request of an unsolicited caller — no exceptions.',
      'Never share your phone screen while opening banking apps, password managers, or SMS OTP messages.',
      'Disable "Install unknown apps" on Android devices to prevent sideloaded spyware APKs.',
      'Only allow official IT support you personally initiated through a known workplace or verified vendor channel.',
      'Turn on notification hiding on lock screens so OTPs are less visible during accidental screen shares.',
    ],
    ifTargetedActions: [
      'Turn off Wi-Fi and mobile data immediately (or enable Airplane Mode) to sever remote control instantly.',
      'Uninstall AnyDesk, TeamViewer, QuickSupport, or any unknown app installed during the call.',
      'From a separate, clean device, change your banking, UPI, and primary email passwords right away.',
      'Contact your bank fraud desk and dial 1930 if any unauthorized transfer occurred.',
      'If suspicious APKs were installed, back up essential personal photos and perform a factory reset.',
    ],
    typicalScript:
      '"Download AnyDesk from the Play Store and read out the 9-digit address so our cyber cell technician can verify your phone is not compromised."',
    psychologicalHook: 'Technical intimidation paired with the illusion of receiving fast, official hands-on help.',
    legalReality: 'No bank, police unit, or telecom regulator ever needs remote control access to your phone or laptop.',
    counterMove: 'Disconnect internet immediately, uninstall the remote access app, and secure banking credentials from another device.',
  },
];

export const REALITY_CHECK_ITEMS = [
  {
    claim: 'Official "Digital Arrest" on video call',
    reality: 'No law permits arrest or detention over Skype, WhatsApp, or Zoom.',
  },
  {
    claim: 'Transfer money to RBI / Court safe account',
    reality: 'No agency asks citizens to transfer money to prove innocence.',
  },
  {
    claim: 'Keep the investigation secret from family',
    reality: 'Real investigations allow legal counsel and family contact.',
  },
  {
    claim: 'Warrant or police badge sent as WhatsApp PDF',
    reality: 'PDFs and uniform backdrops are easily forged; verify in person.',
  },
];

export const DEFAULT_ASSESSMENTS = [
  {
    id: 'seed-1',
    timestamp: '2026-12-28T16:40:00.000Z',
    source: 'analyzer' as const,
    phoneNumber: '+91 98201 44120',
    callerClaim: 'CBI / Crime Branch',
    transcript:
      'Inspector claimed an arrest warrant was issued linked to Aadhaar money laundering and ordered a continuous Skype video call for digital arrest verification. Demanded immediate transfer to RBI safe account.',
    score: 94,
    level: 'critical' as const,
    matchedSignals: [
      {
        id: 's1',
        category: 'authority' as const,
        label: 'Law enforcement impersonation',
        phrase: 'CBI',
        weight: 16,
        explanation: 'Scammers frequently impersonate CBI, ED, or Crime Branch officers.',
      },
      {
        id: 's2',
        category: 'coercion' as const,
        label: 'Digital arrest threat',
        phrase: 'digital arrest',
        weight: 28,
        explanation: 'Digital arrest does not exist in law. This is a hallmark scam phrase.',
      },
      {
        id: 's3',
        category: 'financial' as const,
        label: 'Safe account transfer demand',
        phrase: 'RBI safe account',
        weight: 26,
        explanation: 'No central bank or court uses personal verification accounts.',
      },
      {
        id: 's4',
        category: 'coercion' as const,
        label: 'Forced video custody',
        phrase: 'Skype video call',
        weight: 14,
        explanation: 'Real agencies do not interrogate citizens over consumer video apps.',
      },
    ],
    numberFlags: [
      {
        label: 'Mobile number posing as official office',
        detail: 'Official police and CBI offices do not issue arrest warrants from personal +91 mobile numbers.',
        weight: 10,
      },
    ],
    recommendations: [
      'Disconnect the call immediately and block the number.',
      'Do not transfer any funds or share OTPs.',
      'Report the number to 1930 / cybercrime.gov.in.',
    ],
    reported: true,
  },
  {
    id: 'seed-2',
    timestamp: '2026-12-26T10:15:00.000Z',
    source: 'analyzer' as const,
    phoneNumber: '+1 844 509 2219',
    callerClaim: 'Customs / FedEx Courier',
    transcript:
      'Automated message claimed a FedEx parcel to Taiwan contained illegal items. Connected to someone asking for PAN card confirmation and AnyDesk screen sharing to clear the account.',
    score: 76,
    level: 'high' as const,
    matchedSignals: [
      {
        id: 's5',
        category: 'authority' as const,
        label: 'Courier / Customs pretext',
        phrase: 'FedEx parcel',
        weight: 16,
        explanation: 'Fake seized courier parcels are the most common opening hook.',
      },
      {
        id: 's6',
        category: 'pii' as const,
        label: 'Remote access tool request',
        phrase: 'AnyDesk',
        weight: 24,
        explanation: 'Remote access apps allow scammers to view OTPs and bank details.',
      },
      {
        id: 's7',
        category: 'pii' as const,
        label: 'Government ID request',
        phrase: 'PAN card',
        weight: 12,
        explanation: 'Identity numbers are harvested to make threats feel authentic.',
      },
    ],
    numberFlags: [
      {
        label: 'International / VoIP-style prefix',
        detail: 'Unexpected +1 toll-free or international numbers handling domestic courier alerts warrant caution.',
        weight: 12,
      },
    ],
    recommendations: [
      'Do not install remote access software.',
      'Verify any shipment directly on the official carrier website.',
    ],
    reported: false,
  },
  {
    id: 'seed-3',
    timestamp: '2026-12-21T19:05:00.000Z',
    source: 'manual' as const,
    phoneNumber: '1800 102 4400',
    callerClaim: 'Bank Fraud Desk',
    transcript:
      'Declined card transaction alert advising me to call the number printed on the back of the card or visit a branch. Explicitly reminded me not to share OTP or PIN.',
    score: 8,
    level: 'low' as const,
    matchedSignals: [],
    numberFlags: [],
    recommendations: [
      'Still verify independently using the phone number on your physical bank card.',
      'Never share OTPs or PINs even on inbound calls.',
    ],
    reported: false,
  },
];
