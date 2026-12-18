// Custom entry point: install side-effect polyfills first, then register the
// Expo Router app and the Android Autofill picker root. Do not reorder the
// polyfills import.
import './src/polyfills';
import { AppRegistry } from 'react-native';
import { AutofillRoot } from './src/autofill/AutofillRoot';
import 'expo-router/entry';

AppRegistry.registerComponent('SopsPassAutofill', () => AutofillRoot);
