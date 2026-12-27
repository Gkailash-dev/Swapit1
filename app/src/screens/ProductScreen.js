import { Linking, ScrollView, Text, View } from 'react-native';

import { request } from '../api';
import { useAuth } from '../auth';
import { Photo, price } from '../components';
import { Button, ErrorText, Loading, confirm, styles } from '../ui';
import { useLoad } from '../useLoad';

export default function ProductScreen({ navigation, route }) {
  const { user } = useAuth();
  const { data: product, error, setError } = useLoad(`/products/${route.params.id}`);

  if (!product) return error ? <ErrorText>{error}</ErrorText> : <Loading />;

  const open = (url) => Linking.openURL(url).catch(() => setError('No app can open that on this device'));

  function remove() {
    confirm(`Delete "${product.name}"?`, async () => {
      try {
        await request(`/products/${product.id}`, { method: 'DELETE' });
        navigation.goBack();
      } catch (e) {
        setError(e.message);
      }
    });
  }

  return (
    <ScrollView style={styles.screen} contentContainerStyle={[styles.form, { gap: 12 }]}>
      <Photo uri={product.image} style={{ aspectRatio: 4 / 3 }} />
      <View style={{ gap: 4 }}>
        <Text style={{ fontSize: 26, fontWeight: '700' }}>{price(product.price)}</Text>
        <Text style={styles.title}>{product.name}</Text>
        <Text style={styles.muted}>{product.location} · {product.quantity} available</Text>
      </View>
      <Text style={{ fontSize: 16, lineHeight: 23 }}>{product.description}</Text>

      <View style={styles.card}>
        <Text style={styles.title}>Seller</Text>
        <Text selectable>{product.email}</Text>
        <Text selectable>{product.phoneNumber}</Text>
        {!product.mine && (
          <View style={styles.row}>
            <Button title="Call" onPress={() => open(`tel:${product.phoneNumber}`)} />
            <Button variant="outline" title="Email" onPress={() => open(`mailto:${product.email}?subject=${encodeURIComponent(product.name)}`)} />
          </View>
        )}
      </View>

      <ErrorText>{error}</ErrorText>
      {product.mine && <Button title="Edit" onPress={() => navigation.navigate('ProductForm', { product })} />}
      {(product.mine || user?.role === 'ADMIN') && <Button variant="danger" title="Delete" onPress={remove} />}
    </ScrollView>
  );
}
