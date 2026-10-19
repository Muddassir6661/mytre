import axios from 'axios';
import { API_BASE } from '../config/constants';

const api = axios.create({ baseURL: API_BASE, timeout: 5000 });

/** List saved reports */
export const getReports = () => api.get('/api/reports');

/** Full report JSON */
export const getReport = (id) => api.get(`/api/reports/${id}`);
