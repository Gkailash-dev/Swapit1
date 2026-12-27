import { Image, Pressable, Text, View } from 'react-native';

import { colors, styles } from './ui';

export const price = (value) => (value == null ? 'Price on request' : `₹${Number(value).toLocaleString('en-IN')}`);

export function Photo({ uri, style }) {
  return uri ? (
    <Image source={{ uri }} style={[styles.photo, style]} resizeMode="cover" />
  ) : (
    <View style={[styles.photo, style, { alignItems: 'center', justifyContent: 'center' }]}>
      <Text style={styles.muted}>No photo</Text>
    </View>
  );
}

export function ProductTile({ product, onPress }) {
  return (
    <Pressable accessibilityRole="button" accessibilityLabel={product.name} onPress={onPress} style={({ pressed }) => [styles.tile, pressed && { opacity: 0.7 }]}>
      <Photo uri={product.image} style={{ aspectRatio: 1, borderRadius: 0 }} />
      <View style={{ padding: 10, gap: 2 }}>
        <Text style={{ fontSize: 17, fontWeight: '700', color: colors.text }}>{price(product.price)}</Text>
        <Text numberOfLines={1} style={{ color: colors.text }}>{product.name}</Text>
        <Text numberOfLines={1} style={styles.muted}>{product.location}</Text>
      </View>
    </Pressable>
  );
}
