import { DarkTheme, DefaultTheme, Stack, ThemeProvider } from 'expo-router';
import { StatusBar } from 'expo-status-bar';
import * as SystemUI from 'expo-system-ui';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Platform, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaProvider } from 'react-native-safe-area-context';
import { AppProvider, useApp } from '../state/AppContext';
import { Button, Header, Screen } from '../ui/kit';
import { space, useAppTheme } from '../ui/theme';

export default function RootLayout() {
  const theme = useAppTheme();

  // The navigator's own backdrop is visible during push/pop transitions —
  // syncing every navigation color to the active app theme prevents flashes
  // on Android while navigating in either dark or light appearance.
  const navTheme = useMemo(() => {
    const base = theme.isDark ? DarkTheme : DefaultTheme;
    return {
      ...base,
      colors: {
        ...base.colors,
        primary: theme.colors.accent,
        background: theme.colors.bg,
        card: theme.colors.bg,
        text: theme.colors.text,
        border: theme.colors.border,
        notification: theme.colors.accent,
      },
    };
  }, [theme]);

  useEffect(() => {
    // Root view / window background on Android — visible behind screens during
    // transitions and under the edge-to-edge transparent system bars.
    if (Platform.OS !== 'web') void SystemUI.setBackgroundColorAsync(theme.colors.bg);
  }, [theme.colors.bg]);

  const content = (
    <ThemeProvider value={navTheme}>
      <AppProvider>
        <StatusBar style={theme.statusBarStyle} animated />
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
  const theme = useAppTheme();

  if (!app.ready) {
    return (
      <Screen>
        <Header title="sops-pass" />
        <View style={styles.center}>
          <Text
            style={theme.type.subtitle}
            allowFontScaling
            maxFontSizeMultiplier={theme.fontScale.content}
          >
            Loading…
          </Text>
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
        contentStyle: { backgroundColor: theme.colors.bg },
        statusBarStyle: theme.statusBarStyle,
        animation: 'slide_from_right',
      }}
    >
      <Stack.Screen name="index" />
      <Stack.Screen name="entry" />
      <Stack.Screen name="add" />
      <Stack.Screen name="settings" />
      <Stack.Screen name="setup" />
    </Stack>
  );
}

function GlobalLockScreen() {
  const app = useApp();
  const theme = useAppTheme();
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
      <ScrollView contentContainerStyle={styles.lockScroll} keyboardShouldPersistTaps="handled">
        <Text
          style={[theme.type.heroIcon, styles.lockIcon]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.fixed}
          accessibilityElementsHidden
          importantForAccessibility="no"
        >
          🔒
        </Text>
        <Text
          style={[theme.type.title, styles.lockTitle]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.control}
        >
          Locked
        </Text>
        <Text
          style={[theme.type.subtitle, styles.lockSubtitle]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.content}
        >
          Unlock to view your password store.
        </Text>
        <Button title="Unlock" onPress={() => void doUnlock()} loading={unlocking} disabled={unlocking} />
      </ScrollView>
    </Screen>
  );
}

const styles = StyleSheet.create({
  center: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    padding: space.xl,
  },
  lockScroll: {
    flexGrow: 1,
    alignItems: 'center',
    justifyContent: 'center',
    padding: space.xl,
  },
  lockIcon: {
    marginBottom: space.md,
  },
  lockTitle: {
    marginBottom: space.xs,
  },
  lockSubtitle: {
    marginBottom: space.xl,
    textAlign: 'center',
    paddingHorizontal: space.xl,
  },
});
