import { useCallback, useEffect, useState } from 'react';
import { FlatList, Text, View } from 'react-native';

import { request } from '../api';
import { useAuth } from '../auth';
import { Button, ErrorText, confirm, styles } from '../ui';

export default function UsersScreen() {
  const { user } = useAuth();
  const [users, setUsers] = useState([]);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      setUsers(await request('/admin/users'));
      setError('');
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  function remove(target) {
    confirm(`Delete user "${target.username}"?`, async () => {
      try {
        await request(`/admin/users/${target.id}`, { method: 'DELETE' });
        load();
      } catch (e) {
        setError(e.message);
      }
    });
  }

  return (
    <FlatList
      style={styles.screen}
      contentContainerStyle={styles.list}
      data={users}
      keyExtractor={(u) => String(u.id)}
      ListHeaderComponent={<ErrorText>{error}</ErrorText>}
      renderItem={({ item }) => (
        <View style={styles.card}>
          <Text style={styles.title}>{item.username}</Text>
          <Text style={styles.muted}>{item.email} · {item.role}</Text>
          {item.id !== user.id && (
            <View style={styles.row}>
              <Button variant="danger" title="Delete" onPress={() => remove(item)} />
            </View>
          )}
        </View>
      )}
    />
  );
}
