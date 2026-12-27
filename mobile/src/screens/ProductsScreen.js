import { useFocusEffect } from '@react-navigation/native';
import { useCallback, useRef, useState } from 'react';
import { FlatList, Image, Text, TextInput, View } from 'react-native';

import { request } from '../api';
import { useAuth } from '../auth';
import { Button, ErrorText, Loading, confirm, styles } from '../ui';

function ProductCard({ product, onDelete }) {
  const [open, setOpen] = useState(false);
  return (
    <View style={styles.card}>
      {product.image ? (
        <Image source={{ uri: product.image }} style={{ width: '100%', height: 200, borderRadius: 10 }} resizeMode="cover" />
      ) : null}
      <Text style={styles.title}>{product.name}</Text>
      <Text>{product.description}</Text>
      <Text style={styles.muted}>Available: {product.quantity}</Text>
      <Text style={styles.title}>₹{product.price}</Text>
      {open && (
        <View>
          <Text>Email: {product.email}</Text>
          <Text>Phone: {product.phoneNumber}</Text>
          <Text>Location: {product.location}</Text>
        </View>
      )}
      <View style={styles.row}>
        <Button variant="outline" title={open ? 'Hide seller' : 'Show seller'} onPress={() => setOpen(!open)} />
        {onDelete && <Button variant="danger" title="Delete" onPress={onDelete} />}
      </View>
    </View>
  );
}

export default function ProductsScreen({ navigation }) {
  const { user, logout } = useAuth();
  const [products, setProducts] = useState(null);
  const [keyword, setKeyword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const searched = useRef('');
  const latest = useRef(0);

  const load = useCallback(async () => {
    const id = ++latest.current;
    setLoading(true);
    try {
      const result = await request(`/products?keyword=${encodeURIComponent(searched.current)}`);
      // A newer search may have started while this one was running
      if (id !== latest.current) return;
      setProducts(result);
      setError('');
    } catch (e) {
      if (id === latest.current) setError(e.message);
    } finally {
      if (id === latest.current) setLoading(false);
    }
  }, []);

  // Reload whenever the screen is shown again, for example after adding a product
  useFocusEffect(useCallback(() => { load(); }, [load]));

  function search() {
    searched.current = keyword.trim();
    load();
  }

  function remove(product) {
    confirm(`Delete "${product.name}"?`, async () => {
      try {
        await request(`/admin/products/${product.id}`, { method: 'DELETE' });
        load();
      } catch (e) {
        setError(e.message);
      }
    });
  }

  const header = (
    <View style={{ gap: 10, marginBottom: 12 }}>
      <View style={styles.row}>
        {user ? (
          <>
            <Button title="Add product" onPress={() => navigation.navigate('AddProduct')} />
            {user.role === 'ADMIN' && <Button title="Users" onPress={() => navigation.navigate('Users')} />}
            <Button variant="outline" title="Log out" onPress={() => logout().catch(() => {})} />
            <Text style={styles.muted}>{user.username}</Text>
          </>
        ) : (
          <>
            <Button title="Log in" onPress={() => navigation.navigate('Login')} />
            <Button variant="outline" title="Create account" onPress={() => navigation.navigate('Register')} />
          </>
        )}
      </View>
      <TextInput
        style={styles.input}
        placeholder="Search name, description or location"
        value={keyword}
        onChangeText={setKeyword}
        onSubmitEditing={search}
        returnKeyType="search"
      />
      <Button title="Search" onPress={search} />
      <ErrorText>{error}</ErrorText>
    </View>
  );

  return (
    <FlatList
      style={styles.screen}
      contentContainerStyle={styles.list}
      data={products ?? []}
      keyExtractor={(p) => String(p.id)}
      ListHeaderComponent={header}
      ListEmptyComponent={loading ? <Loading /> : error ? null : <Text style={styles.muted}>No products found.</Text>}
      refreshing={loading}
      onRefresh={load}
      keyboardShouldPersistTaps="handled"
      renderItem={({ item }) => (
        <ProductCard product={item} onDelete={user?.role === 'ADMIN' ? () => remove(item) : null} />
      )}
    />
  );
}
