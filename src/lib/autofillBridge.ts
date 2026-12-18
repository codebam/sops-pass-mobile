import { NativeModules, Platform } from 'react-native';

export interface AutofillRequestInfo {
  active: boolean;
  webDomain: string | null;
  appPackage: string | null;
  hasUsername: boolean;
  hasPassword: boolean;
  hasOtp: boolean;
}

interface NativeSopsPassAutofill {
  getRequest(): Promise<AutofillRequestInfo>;
  complete(username: string | null, password: string | null, otp: string | null): Promise<void>;
  cancel(): Promise<void>;
  isServiceEnabled(): Promise<boolean>;
  openAutofillSettings(): Promise<void>;
}

const EMPTY_REQUEST: AutofillRequestInfo = {
  active: false,
  webDomain: null,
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

export async function getAutofillRequest(): Promise<AutofillRequestInfo> {
  const mod = getNativeModule();
  if (!mod) return EMPTY_REQUEST;
  try {
    return await mod.getRequest();
  } catch {
    return EMPTY_REQUEST;
  }
}

export async function completeAutofill(
  username: string | null,
  password: string | null,
  otp: string | null,
): Promise<void> {
  const mod = getNativeModule();
  if (!mod) return;
  await mod.complete(username, password, otp);
}

export async function cancelAutofill(): Promise<void> {
  const mod = getNativeModule();
  if (!mod) return;
  await mod.cancel();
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
