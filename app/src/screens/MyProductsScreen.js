import { Text, View } from 'react-native';

import ProductGrid from '../ProductGrid';
import { Button, ErrorText, Loading, styles } from '../ui';
import { useLoad } from '../useLoad';

export default function MyProductsScreen({ navigation }) {
  const { data, error, loading, load } = useLoad('/products/mine');

  const header = (
    <View style={{ padding: 6, gap: 10 }}>
      <Button title="Sell something" onPress={() => navigation.navigate('ProductForm')} />
      <ErrorText>{error}</ErrorText>
    </View>
  );

  return (
    <ProductGrid
      products={data ?? []}
      navigation={navigation}
      header={header}
      empty={loading ? <Loading /> : error ? null : <Text style={[styles.muted, { padding: 6 }]}>You have not listed anything yet.</Text>}
      refreshing={loading && data !== null}
      onRefresh={load}
    />
  );
}
