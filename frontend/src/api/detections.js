import axios from 'axios';
import { API_BASE } from '../config/constants';

const api = axios.create({ baseURL: API_BASE, timeout: 5000 });

/** Latest Wazuh alerts — poll every 5 s */
export const getLiveDetections = () => api.get('/api/detections/live');

/** Single alert detail */
export const getDetection = (alertId) => api.get(`/api/detections/${alertId}`);
