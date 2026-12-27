import { FlatList, View, useWindowDimensions } from 'react-native';

import { ProductTile } from './components';
import { styles } from './ui';

/** Two to four columns, depending on how wide the screen is. */
export default function ProductGrid({ products, navigation, header, empty, refreshing, onRefresh }) {
  const { width } = useWindowDimensions();
  const columns = width >= 900 ? 4 : width >= 600 ? 3 : 2;
  const itemWidth = `${100 / columns}%`;
  return (
    <FlatList
      // FlatList cannot change its column count without being recreated
      key={columns}
      numColumns={columns}
      style={styles.screen}
      contentContainerStyle={styles.grid}
      data={products}
      keyExtractor={(p) => String(p.id)}
      ListHeaderComponent={header}
      ListEmptyComponent={empty}
      refreshing={refreshing}
      onRefresh={onRefresh}
      keyboardShouldPersistTaps="handled"
      renderItem={({ item }) => (
        <View style={{ width: itemWidth, padding: 6 }}>
          <ProductTile product={item} onPress={() => navigation.navigate('Product', { id: item.id })} />
        </View>
      )}
    />
  );
}
