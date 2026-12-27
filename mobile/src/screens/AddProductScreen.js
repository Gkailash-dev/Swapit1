import * as ImagePicker from 'expo-image-picker';
import { useState } from 'react';
import { Image, Platform, View } from 'react-native';

import { request } from '../api';
import { Button, ErrorText, Field, Form } from '../ui';

const FIELDS = [
  ['name', 'Product name', { autoCapitalize: 'sentences' }],
  ['description', 'Description', { autoCapitalize: 'sentences' }],
  ['quantity', 'Quantity', { keyboardType: 'number-pad' }],
  ['price', 'Price (₹)', { keyboardType: 'decimal-pad' }],
  ['email', 'Contact email', { keyboardType: 'email-address' }],
  ['phone_number', 'Phone number (10 digits)', { keyboardType: 'phone-pad' }],
  ['location', 'Location', { autoCapitalize: 'words' }],
];

export default function AddProductScreen({ navigation }) {
  const [values, setValues] = useState({});
  const [photo, setPhoto] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function pickPhoto() {
    const result = await ImagePicker.launchImageLibraryAsync({ mediaTypes: ['images'], quality: 0.7 });
    if (!result.canceled) setPhoto(result.assets[0]);
  }

  async function submit() {
    if (FIELDS.some(([key]) => !values[key]?.trim()) || !photo) return setError('Fill in every field and choose a photo');
    if (!/^\d{10}$/.test(values.phone_number.trim())) return setError('The phone number must be 10 digits');
    const price = Number(values.price);
    if (!Number.isFinite(price) || price < 0) return setError('Enter a valid price');

    const form = new FormData();
    FIELDS.forEach(([key]) => form.append(key, values[key].trim()));
    if (Platform.OS === 'web') {
      form.append('file', photo.file);
    } else {
      form.append('file', { uri: photo.uri, name: photo.fileName || 'photo.jpg', type: photo.mimeType || 'image/jpeg' });
    }

    setBusy(true);
    setError('');
    try {
      await request('/products', { method: 'POST', form });
      navigation.goBack();
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  return (
    <Form>
      {FIELDS.map(([key, label, props]) => (
        <Field key={key} label={label} value={values[key] ?? ''} onChangeText={(v) => setValues((old) => ({ ...old, [key]: v }))} {...props} />
      ))}
      <View style={{ gap: 10, marginBottom: 12 }}>
        {photo && <Image source={{ uri: photo.uri }} style={{ width: '100%', height: 200, borderRadius: 10 }} />}
        <Button variant="outline" title={photo ? 'Change photo' : 'Choose photo'} onPress={pickPhoto} />
      </View>
      <ErrorText>{error}</ErrorText>
      <Button title={busy ? 'Uploading…' : 'Add product'} onPress={submit} disabled={busy} />
    </Form>
  );
}
