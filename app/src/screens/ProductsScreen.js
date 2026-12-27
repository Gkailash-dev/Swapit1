import { useState } from 'react';
import { Text, TextInput, View } from 'react-native';

import ProductGrid from '../ProductGrid';
import { useAuth } from '../auth';
import { Button, ErrorText, Loading, styles } from '../ui';
import { useLoad } from '../useLoad';

export default function ProductsScreen({ navigation }) {
  const { user, logout } = useAuth();
  const [text, setText] = useState('');
  const [keyword, setKeyword] = useState('');
  const { data, error, loading, load } = useLoad(`/products?keyword=${encodeURIComponent(keyword)}`);

  // Searching for the same words again should still refresh
  const search = () => (text.trim() === keyword ? load() : setKeyword(text.trim()));

  const header = (
    <View style={{ gap: 10, padding: 6 }}>
      <View style={styles.row}>
        {user ? (
          <>
            <Button title="Sell something" onPress={() => navigation.navigate('ProductForm')} />
            <Button variant="outline" title="My products" onPress={() => navigation.navigate('MyProducts')} />
            {user.role === 'ADMIN' && <Button variant="outline" title="Users" onPress={() => navigation.navigate('Users')} />}
            <Button variant="outline" title="Log out" onPress={() => logout().catch(() => {})} />
          </>
        ) : (
          <>
            <Button title="Log in" onPress={() => navigation.navigate('Login')} />
            <Button variant="outline" title="Create account" onPress={() => navigation.navigate('Register')} />
          </>
        )}
      </View>
      <View style={[styles.row, { flexWrap: 'nowrap' }]}>
        <TextInput
          style={[styles.input, { flex: 1, minWidth: 0 }]}
          placeholder="Search items or places"
          value={text}
          onChangeText={setText}
          onSubmitEditing={search}
          returnKeyType="search"
        />
        <Button title="Search" onPress={search} />
      </View>
      <ErrorText>{error}</ErrorText>
    </View>
  );

  return (
    <ProductGrid
      products={data ?? []}
      navigation={navigation}
      header={header}
      empty={loading ? <Loading /> : error ? null : <Text style={[styles.muted, { padding: 6 }]}>No products found.</Text>}
      refreshing={loading && data !== null}
      onRefresh={load}
    />
  );
}
