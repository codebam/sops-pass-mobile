import { DarkTheme, Stack, ThemeProvider } from 'expo-router';
import { StatusBar } from 'expo-status-bar';
import * as SystemUI from 'expo-system-ui';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Platform, StyleSheet, Text, View } from 'react-native';
import { SafeAreaProvider } from 'react-native-safe-area-context';
import { AppProvider, useApp } from '../state/AppContext';
import { Button, Header, Screen } from '../ui/kit';
import { colors, space, type as typography } from '../ui/theme';

// The navigator's own backdrop is visible during push/pop transitions — the
// default (light) navigation theme flashes white on Android while going back,
// so every theme color here has to be the app background.
const navTheme = {
  ...DarkTheme,
  colors: {
    ...DarkTheme.colors,
    primary: colors.accent,
    background: colors.bg,
    card: colors.bg,
    text: colors.text,
    border: colors.border,
    notification: colors.accent,
  },
};

export default function RootLayout() {
  useEffect(() => {
    // Root view / window background on Android — the area behind screens during
    // transitions. Matches android:windowBackground written at prebuild time.
    if (Platform.OS !== 'web') void SystemUI.setBackgroundColorAsync(colors.bg);
  }, []);

  const content = (
    <ThemeProvider value={navTheme}>
      <AppProvider>
        <StatusBar style="light" />
        <LockGate />
      </AppProvider>
    </ThemeProvider>
  );

  // SDK 58 disables automatic safe-area measurements on web. Web screens use
  // CSS env() insets instead; native retains the existing provider behavior.
  if (Platform.OS === 'web') return content;
  return <SafeAreaProvider>{content}</SafeAreaProvider>;
}

/**
 * Gates the entire navigator behind boot readiness and biometric lock so
 * /entry, /settings, and deep links never mount while locked. Unmounting
 * the Stack on lock/background also clears route-local reveal flags.
 */
function LockGate() {
  const app = useApp();

  if (!app.ready) {
    return (
      <Screen>
        <Header title="sops-pass" />
        <View style={styles.center}>
          <Text style={typography.subtitle}>Loading…</Text>
        </View>
      </Screen>
    );
  }

  if (app.locked) {
    return <GlobalLockScreen />;
  }

  return (
    <Stack
      screenOptions={{
        headerShown: false,
        contentStyle: { backgroundColor: colors.bg },
        animation: 'slide_from_right',
      }}
    />
  );
}

function GlobalLockScreen() {
  const app = useApp();
  const [unlocking, setUnlocking] = useState(false);
  const inFlightRef = useRef(false);
  const attemptedRef = useRef(false);

  const doUnlock = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setUnlocking(true);
    try {
      await app.unlock();
    } finally {
      inFlightRef.current = false;
      setUnlocking(false);
    }
  }, [app]);

  useEffect(() => {
    if (attemptedRef.current) return;
    attemptedRef.current = true;
    void doUnlock();
  }, [doUnlock]);

  return (
    <Screen>
      <View style={styles.center}>
        <Text style={{ fontSize: 42, marginBottom: space.md }}>🔒</Text>
        <Text style={{ ...typography.title, marginBottom: space.xs }}>Locked</Text>
        <Text style={{ ...typography.subtitle, marginBottom: space.xl, textAlign: 'center', paddingHorizontal: space.xl }}>
          Unlock to view your password store.
        </Text>
        <Button title="Unlock" onPress={() => void doUnlock()} loading={unlocking} disabled={unlocking} />
      </View>
    </Screen>
  );
}

const styles = StyleSheet.create({
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', paddingBottom: 80 },
});
