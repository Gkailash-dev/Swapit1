import * as ImagePicker from 'expo-image-picker';
import { useState } from 'react';
import { Platform, View } from 'react-native';

import { request } from '../api';
import { useAuth } from '../auth';
import { Photo } from '../components';
import { Button, ErrorText, Field, Form } from '../ui';

const FIELDS = [
  ['name', 'Product name', { autoCapitalize: 'sentences' }],
  ['description', 'Description', { autoCapitalize: 'sentences', multiline: true }],
  ['price', 'Price (₹)', { keyboardType: 'decimal-pad' }],
  ['quantity', 'Quantity', { keyboardType: 'number-pad' }],
  ['location', 'Location', { autoCapitalize: 'words' }],
  ['email', 'Contact email', { keyboardType: 'email-address' }],
  ['phoneNumber', 'Phone number (10 digits)', { keyboardType: 'phone-pad' }],
];

function photoForm(photo) {
  const form = new FormData();
  if (Platform.OS === 'web') {
    form.append('file', photo.file);
  } else {
    form.append('file', { uri: photo.uri, name: photo.fileName || 'photo.jpg', type: photo.mimeType || 'image/jpeg' });
  }
  return form;
}

/** Adds a product, or edits one when route.params.product is given. */
export default function ProductFormScreen({ navigation, route }) {
  const { user } = useAuth();
  const product = route.params?.product;
  const [values, setValues] = useState(() =>
    Object.fromEntries(FIELDS.map(([key]) => [key, String(product?.[key] ?? (key === 'email' ? user.email ?? '' : ''))])),
  );
  const [photo, setPhoto] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function pickPhoto() {
    const result = await ImagePicker.launchImageLibraryAsync({ mediaTypes: ['images'], quality: 0.7 });
    if (!result.canceled) setPhoto(result.assets[0]);
  }

  async function submit() {
    const clean = Object.fromEntries(FIELDS.map(([key]) => [key, values[key].trim()]));
    if (FIELDS.some(([key]) => !clean[key]) || (!product && !photo)) {
      return setError(product ? 'Fill in every field' : 'Fill in every field and choose a photo');
    }
    if (!/^\d{10}$/.test(clean.phoneNumber)) return setError('The phone number must be 10 digits');
    if (!Number.isFinite(Number(clean.price)) || Number(clean.price) < 0) return setError('Enter a valid price');

    setBusy(true);
    setError('');
    try {
      if (product) {
        await request(`/products/${product.id}`, {
          method: 'PUT',
          json: { ...clean, price: Number(clean.price), phoneNumber: Number(clean.phoneNumber) },
        });
        if (photo) await request(`/products/${product.id}/photo`, { method: 'POST', form: photoForm(photo) });
      } else {
        const form = photoForm(photo);
        FIELDS.forEach(([key]) => form.append(key === 'phoneNumber' ? 'phone_number' : key, clean[key]));
        await request('/products', { method: 'POST', form });
      }
      navigation.goBack();
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  const shown = photo?.uri ?? product?.image;
  return (
    <Form>
      <View style={{ gap: 10, marginBottom: 12 }}>
        {shown && <Photo uri={shown} style={{ aspectRatio: 4 / 3 }} />}
        <Button variant="outline" title={shown ? 'Change photo' : 'Choose photo'} onPress={pickPhoto} />
      </View>
      {FIELDS.map(([key, label, props]) => (
        <Field key={key} label={label} value={values[key]} onChangeText={(v) => setValues((old) => ({ ...old, [key]: v }))} {...props} />
      ))}
      <ErrorText>{error}</ErrorText>
      <Button title={busy ? 'Saving…' : product ? 'Save changes' : 'List product'} onPress={submit} disabled={busy} />
    </Form>
  );
}
