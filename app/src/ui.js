import { ActivityIndicator, Alert, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';

export const colors = { primary: '#4a90e2', danger: '#e74c3c', text: '#2c3e50', muted: '#7f8c8d', bg: '#f5f7fa' };

export function Button({ title, onPress, variant = 'primary', disabled }) {
  const outline = variant === 'outline';
  const color = variant === 'danger' ? colors.danger : colors.primary;
  return (
    <Pressable
      accessibilityRole="button"
      onPress={onPress}
      disabled={disabled}
      style={({ pressed }) => [
        styles.button,
        { borderColor: color, backgroundColor: outline ? 'transparent' : color },
        (pressed || disabled) && { opacity: 0.6 },
      ]}
    >
      <Text style={[styles.buttonText, outline && { color }]}>{title}</Text>
    </Pressable>
  );
}

export function Field({ label, ...props }) {
  return (
    <View style={styles.field}>
      <Text style={styles.label}>{label}</Text>
      <TextInput accessibilityLabel={label} style={styles.input} autoCapitalize="none" {...props} />
    </View>
  );
}

export function Form({ children }) {
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.form} keyboardShouldPersistTaps="handled" automaticallyAdjustKeyboardInsets>
      {children}
    </ScrollView>
  );
}

export function ErrorText({ children }) {
  return children ? <Text accessibilityRole="alert" style={styles.error}>{children}</Text> : null;
}

export function Loading() {
  return <ActivityIndicator size="large" color={colors.primary} style={{ flex: 1, margin: 24 }} />;
}

// Alert.alert does nothing on web
export function confirm(message, onYes) {
  if (Platform.OS === 'web') {
    if (window.confirm(message)) onYes();
    return;
  }
  Alert.alert('Please confirm', message, [
    { text: 'Cancel', style: 'cancel' },
    { text: 'Delete', style: 'destructive', onPress: onYes },
  ]);
}

export const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: colors.bg },
  form: { padding: 20, width: '100%', maxWidth: 480, alignSelf: 'center' },
  list: { padding: 12, width: '100%', maxWidth: 640, alignSelf: 'center' },
  grid: { padding: 6, width: '100%', maxWidth: 1100, alignSelf: 'center' },
  tile: { backgroundColor: '#fff', borderRadius: 14, overflow: 'hidden', borderWidth: 1, borderColor: '#e6ebf0' },
  photo: { width: '100%', borderRadius: 12, backgroundColor: '#e6ebf0' },
  row: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, alignItems: 'center' },
  card: { backgroundColor: '#fff', borderRadius: 14, padding: 14, marginBottom: 12, gap: 6, borderWidth: 1, borderColor: '#e6ebf0' },
  title: { fontSize: 18, fontWeight: '600', color: colors.text },
  muted: { color: colors.muted },
  field: { marginBottom: 12 },
  label: { color: colors.text, fontWeight: '500', marginBottom: 4 },
  input: { backgroundColor: '#fff', borderWidth: 1, borderColor: '#dcdde1', borderRadius: 10, padding: 12, fontSize: 16 },
  button: { borderWidth: 1, borderRadius: 24, paddingVertical: 10, paddingHorizontal: 18, alignItems: 'center' },
  buttonText: { color: '#fff', fontWeight: '600' },
  error: { color: colors.danger, marginBottom: 12, textAlign: 'center' },
});
