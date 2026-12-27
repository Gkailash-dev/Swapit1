import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { StatusBar } from 'expo-status-bar';

import { AuthProvider, useAuth } from './src/auth';
import LoginScreen from './src/screens/LoginScreen';
import MyProductsScreen from './src/screens/MyProductsScreen';
import ProductFormScreen from './src/screens/ProductFormScreen';
import ProductScreen from './src/screens/ProductScreen';
import ProductsScreen from './src/screens/ProductsScreen';
import RegisterScreen from './src/screens/RegisterScreen';
import UsersScreen from './src/screens/UsersScreen';
import { Loading } from './src/ui';

const Stack = createNativeStackNavigator();

function Screens() {
  const { user, ready } = useAuth();
  if (!ready) return <Loading />;
  return (
    <NavigationContainer>
      <Stack.Navigator>
        <Stack.Screen name="Products" component={ProductsScreen} options={{ title: 'SwapIt' }} />
        <Stack.Screen name="Product" component={ProductScreen} options={{ title: 'Details' }} />
        {!user ? (
          <>
            <Stack.Screen name="Login" component={LoginScreen} options={{ title: 'Log in' }} />
            <Stack.Screen name="Register" component={RegisterScreen} options={{ title: 'Create account' }} />
          </>
        ) : (
          <>
            <Stack.Screen name="MyProducts" component={MyProductsScreen} options={{ title: 'My products' }} />
            <Stack.Screen
              name="ProductForm"
              component={ProductFormScreen}
              options={({ route }) => ({ title: route.params?.product ? 'Edit product' : 'Sell something' })}
            />
          </>
        )}
        {user?.role === 'ADMIN' && <Stack.Screen name="Users" component={UsersScreen} />}
      </Stack.Navigator>
    </NavigationContainer>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <Screens />
      <StatusBar style="dark" />
    </AuthProvider>
  );
}
