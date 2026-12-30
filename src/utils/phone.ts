import { CallerDemoRecord, CallerReputationSummary, CallerRiskLevel } from '../types/scam';

export interface CountryCodeOption {
  code: string;
  iso: string;
  label: string;
  minDigits: number;
  maxDigits: number;
  placeholder: string;
}

export const COUNTRY_CODES: CountryCodeOption[] = [
  { code: '+91', iso: 'IN', label: 'India (+91)', minDigits: 10, maxDigits: 10, placeholder: '98765 43210' },
  { code: '+1', iso: 'US', label: 'USA / Canada (+1)', minDigits: 10, maxDigits: 10, placeholder: '555 010 1999' },
  { code: '+44', iso: 'GB', label: 'United Kingdom (+44)', minDigits: 9, maxDigits: 11, placeholder: '7700 900123' },
  { code: '+61', iso: 'AU', label: 'Australia (+61)', minDigits: 9, maxDigits: 9, placeholder: '412 345 678' },
  { code: '+65', iso: 'SG', label: 'Singapore (+65)', minDigits: 8, maxDigits: 8, placeholder: '8123 4567' },
  { code: '+971', iso: 'AE', label: 'UAE (+971)', minDigits: 9, maxDigits: 9, placeholder: '50 123 4567' },
  { code: '+60', iso: 'MY', label: 'Malaysia (+60)', minDigits: 9, maxDigits: 10, placeholder: '12 345 6789' },
  { code: '+49', iso: 'DE', label: 'Germany (+49)', minDigits: 10, maxDigits: 11, placeholder: '1512 3456789' },
  { code: '+33', iso: 'FR', label: 'France (+33)', minDigits: 9, maxDigits: 9, placeholder: '6 12 34 56 78' },
  { code: '+81', iso: 'JP', label: 'Japan (+81)', minDigits: 10, maxDigits: 10, placeholder: '90 1234 5678' },
  { code: '+852', iso: 'HK', label: 'Hong Kong (+852)', minDigits: 8, maxDigits: 8, placeholder: '5123 4567' },
  { code: '+94', iso: 'LK', label: 'Sri Lanka (+94)', minDigits: 9, maxDigits: 9, placeholder: '71 234 5678' },
  { code: '+977', iso: 'NP', label: 'Nepal (+977)', minDigits: 10, maxDigits: 10, placeholder: '984 123 4567' },
  { code: '+880', iso: 'BD', label: 'Bangladesh (+880)', minDigits: 10, maxDigits: 10, placeholder: '1712 345678' },
];

export const CALLER_SCAM_CATEGORIES = [
  'Digital Arrest Scam',
  'Fake Police / Government Officer',
  'Bank KYC Phishing',
  'OTP & Banking Fraud',
  'Fake Courier / Customs Parcel',
  'Investment / Trading Scam',
  'Screen Sharing / Remote Access',
  'Other Suspicious Call',
] as const;

export const SUSPICIOUS_CALL_WARNING_SIGNS = [
  {
    id: 'police',
    title: 'Police or cybercrime impersonation',
    detail: 'Claims to be from CBI, ED, local police, customs, or cybercrime units investigating your Aadhaar, SIM, or parcel.',
    accent: 'red' as const,
  },
  {
    id: 'arrest',
    title: 'Threats of immediate arrest',
    detail: 'Pressures you with fake arrest warrants, money-laundering FIRs, or "digital arrest" orders unless you comply immediately.',
    accent: 'orange' as const,
  },
  {
    id: 'money',
    title: 'Demands money or bank transfers',
    detail: 'Asks you to move funds to a "safe government account", verification escrow, UPI ID, or pay a clearance penalty.',
    accent: 'pink' as const,
  },
  {
    id: 'otp',
    title: 'Asks for OTP, passwords, or banking info',
    detail: 'Requests one-time passwords, CVV, PINs, net-banking logins, or debit/credit card numbers to "verify your identity".',
    accent: 'purple' as const,
  },
  {
    id: 'video',
    title: 'Forces you to stay on a video call',
    detail: 'Instructs you not to disconnect, speak to family, or leave the camera view while staging a fake courtroom or station.',
    accent: 'blue' as const,
  },
  {
    id: 'remote',
    title: 'Asks to install remote-access apps',
    detail: 'Directs you to download AnyDesk, TeamViewer, QuickSupport, or unknown APK files to inspect or "protect" your device.',
    accent: 'teal' as const,
  },
];

// Clearly fictional reserved-pattern demo numbers so users can preview
// assessment layouts without ever fabricating reports for real phone numbers.
export const DEMO_CALLER_RECORDS: CallerDemoRecord[] = [
  {
    phoneE164: '+15550190101',
    countryCode: '+1',
    nationalNumber: '5550190101',
    displayNumber: '+1 555-019-0101',
    label: 'High-Risk Demo',
    riskLevel: 'high',
    verifiedReports: 3,
    unverifiedReports: 5,
    distinctReporters: 6,
    latestReportDate: '2026-12-20',
    categories: [
      { category: 'Digital Arrest Scam', count: 5 },
      { category: 'Fake Police / Government Officer', count: 3 },
    ],
    reputationNote:
      'Synthetic demo record using a reserved fictional 555-01xx number. Illustrates how verified and community reports appear together.',
  },
  {
    phoneE164: '+15550190202',
    countryCode: '+1',
    nationalNumber: '5550190202',
    displayNumber: '+1 555-019-0202',
    label: 'Moderate Demo',
    riskLevel: 'moderate',
    verifiedReports: 0,
    unverifiedReports: 2,
    distinctReporters: 2,
    latestReportDate: '2026-12-12',
    categories: [{ category: 'Bank KYC Phishing', count: 2 }],
    reputationNote:
      'Synthetic demo record using a reserved fictional 555-01xx number. Illustrates unverified community submissions awaiting review.',
  },
  {
    phoneE164: '+15550190303',
    countryCode: '+1',
    nationalNumber: '5550190303',
    displayNumber: '+1 555-019-0303',
    label: 'Official Line Demo',
    riskLevel: 'low',
    verifiedReports: 0,
    unverifiedReports: 0,
    distinctReporters: 0,
    latestReportDate: null,
    categories: [],
    reputationNote:
      'Synthetic demo record marked as an illustrative verified helpline reference. Always confirm caller identity by hanging up and dialing the official published number yourself.',
  },
];

export interface ParsedPhoneResult {
  valid: boolean;
  error?: string;
  countryCode: string;
  nationalDigits: string;
  phoneE164: string;
  displayNumber: string;
  formatNotes: string[];
}

export function validateAndNormalizePhone(
  selectedCountryCode: string,
  rawInput: string
): ParsedPhoneResult {
  const trimmed = rawInput.trim();
  const base: ParsedPhoneResult = {
    valid: false,
    countryCode: selectedCountryCode,
    nationalDigits: '',
    phoneE164: '',
    displayNumber: trimmed,
    formatNotes: [],
  };

  if (!trimmed) {
    return { ...base, error: 'Enter a phone number to check.' };
  }

  // Reject alphabetic characters (avoid silently stripping spoofed text)
  if (/[a-zA-Z]/.test(trimmed)) {
    return { ...base, error: 'Phone numbers can only contain digits, spaces, dashes, or parentheses.' };
  }

  let countryCode = selectedCountryCode;
  let digits = trimmed.replace(/\D/g, '');

  // If user pasted a full international number starting with +
  if (trimmed.startsWith('+')) {
    const matched = [...COUNTRY_CODES]
      .sort((a, b) => b.code.length - a.code.length)
      .find((c) => trimmed.replace(/[\s()-]/g, '').startsWith(c.code));

    if (matched) {
      countryCode = matched.code;
      digits = digits.slice(matched.code.replace(/\D/g, '').length);
    } else {
      if (digits.length < 7 || digits.length > 15) {
        return {
          ...base,
          error: 'Enter a valid international number (7 to 15 digits total including country code).',
        };
      }
      const phoneE164 = `+${digits}`;
      return {
        valid: true,
        countryCode: '',
        nationalDigits: digits,
        phoneE164,
        displayNumber: phoneE164,
        formatNotes: [
          'International numbering format detected. Country code is not in the quick list, so length validation used standard E.164 limits (7–15 digits).',
        ],
      };
    }
  }

  const countryMeta = COUNTRY_CODES.find((c) => c.code === countryCode);
  const ccDigits = countryCode.replace(/\D/g, '');

  // Handle redundant trunk prefix '0' (common when pasting Indian numbers like 09876543210)
  if (countryCode === '+91' && digits.length === 11 && digits.startsWith('0')) {
    digits = digits.slice(1);
  }
  // Handle pasted country code without '+'
  if (
    countryMeta &&
    digits.length === countryMeta.maxDigits + ccDigits.length &&
    digits.startsWith(ccDigits)
  ) {
    digits = digits.slice(ccDigits.length);
  }

  if (countryMeta) {
    if (digits.length < countryMeta.minDigits || digits.length > countryMeta.maxDigits) {
      const expected =
        countryMeta.minDigits === countryMeta.maxDigits
          ? `${countryMeta.minDigits}`
          : `${countryMeta.minDigits}–${countryMeta.maxDigits}`;
      return {
        ...base,
        countryCode,
        error: `Please enter a valid ${expected}-digit number for ${countryMeta.label}.`,
      };
    }
  } else if (digits.length < 6 || digits.length > 14) {
    return {
      ...base,
      countryCode,
      error: 'Please enter between 6 and 14 digits for the phone number.',
    };
  }

  const phoneE164 = `${countryCode}${digits}`;
  if (!/^\+[1-9][0-9]{5,14}$/.test(phoneE164)) {
    return {
      ...base,
      countryCode,
      error: 'Unable to parse phone number format. Double-check the digits and country code.',
    };
  }

  const formatNotes: string[] = [];
  if (countryCode === '+91' && digits.length === 10) {
    if (/^[6-9]/.test(digits)) {
      formatNotes.push('Standard 10-digit Indian mobile numbering format.');
    } else if (/^140/.test(digits)) {
      formatNotes.push('Starts with 140 — typically assigned to registered telemarketing lines in India.');
    } else {
      formatNotes.push('Valid 10-digit Indian format (landline/STD or non-mobile range). Format alone does not indicate safety or risk.');
    }
  } else {
    formatNotes.push(
      `Formatted as ${countryMeta ? countryMeta.label : countryCode}. Legitimate organizations and scammers alike can place calls from international numbers — format alone is not proof of fraud.`
    );
  }

  return {
    valid: true,
    countryCode,
    nationalDigits: digits,
    phoneE164,
    displayNumber: formatDisplayNumber(countryCode, digits),
    formatNotes,
  };
}

export function formatDisplayNumber(countryCode: string, nationalDigits: string): string {
  if (countryCode === '+91' && nationalDigits.length === 10) {
    return `+91 ${nationalDigits.slice(0, 5)} ${nationalDigits.slice(5)}`;
  }
  if (countryCode === '+1' && nationalDigits.length === 10) {
    return `+1 ${nationalDigits.slice(0, 3)}-${nationalDigits.slice(3, 6)}-${nationalDigits.slice(6)}`;
  }
  return `${countryCode} ${nationalDigits}`;
}

export function classifyReputation(summary: CallerReputationSummary): CallerRiskLevel {
  if (summary.verifiedReports >= 2) return 'high';
  if (summary.verifiedReports === 1 && summary.unverifiedReports >= 2) return 'high';
  if (summary.distinctReporters >= 4 || summary.unverifiedReports >= 5) return 'high';
  if (summary.verifiedReports >= 1 || summary.unverifiedReports >= 1) return 'moderate';
  return 'unknown';
}
