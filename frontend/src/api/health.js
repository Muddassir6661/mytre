import axios from 'axios';
import { API_BASE } from '../config/constants';

const api = axios.create({ baseURL: API_BASE, timeout: 4000 });

/** GET /api/health — returns { status, wazuh_connected, wazuh_url } */
export const getHealth = () => api.get('/api/health');
