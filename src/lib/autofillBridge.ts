import { NativeModules, Platform } from 'react-native';

export interface AutofillRequestInfo {
  active: boolean;
  sessionId: string | null;
  webDomain: string | null;
  webScheme: string | null;
  appPackage: string | null;
  hasUsername: boolean;
  hasPassword: boolean;
  hasOtp: boolean;
}

interface NativeSopsPassAutofill {
  getRequest(sessionId: string | null): Promise<AutofillRequestInfo>;
  complete(
    sessionId: string | null,
    username: string | null,
    password: string | null,
    otp: string | null,
  ): Promise<void>;
  cancel(sessionId: string | null): Promise<void>;
  isServiceEnabled(): Promise<boolean>;
  openAutofillSettings(): Promise<void>;
}

const EMPTY_REQUEST: AutofillRequestInfo = {
  active: false,
  sessionId: null,
  webDomain: null,
  webScheme: null,
  appPackage: null,
  hasUsername: false,
  hasPassword: false,
  hasOtp: false,
};

function getNativeModule(): NativeSopsPassAutofill | null {
  if (Platform.OS !== 'android') return null;
  const mod = (NativeModules as { SopsPassAutofill?: NativeSopsPassAutofill } | undefined)?.SopsPassAutofill;
  return mod ?? null;
}

export function isAutofillBridgeAvailable(): boolean {
  return getNativeModule() !== null;
}

export async function getAutofillRequest(sessionId: string | null): Promise<AutofillRequestInfo> {
  const mod = getNativeModule();
  if (!mod || !sessionId) return EMPTY_REQUEST;
  try {
    return await mod.getRequest(sessionId);
  } catch {
    return EMPTY_REQUEST;
  }
}

export async function completeAutofill(
  sessionId: string | null,
  username: string | null,
  password: string | null,
  otp: string | null,
): Promise<void> {
  const mod = getNativeModule();
  if (!mod) return;
  await mod.complete(sessionId, username, password, otp);
}

export async function cancelAutofill(sessionId: string | null): Promise<void> {
  const mod = getNativeModule();
  if (!mod) return;
  await mod.cancel(sessionId);
}

export async function isAutofillServiceEnabled(): Promise<boolean> {
  const mod = getNativeModule();
  if (!mod) return false;
  try {
    return Boolean(await mod.isServiceEnabled());
  } catch {
    return false;
  }
}

export async function openAutofillSettings(): Promise<void> {
  const mod = getNativeModule();
  if (!mod) return;
  await mod.openAutofillSettings();
}
