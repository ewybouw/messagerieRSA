import axios from 'axios';

export const api = axios.create({
  baseURL: 'http://localhost:8000', // à changer quand docker est setup
  headers: {
    'Content-Type': 'application/json',
  },
});