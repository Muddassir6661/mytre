import axios from 'axios';
import { API_BASE } from '../config/constants';

const api = axios.create({ baseURL: API_BASE, timeout: 5000 });

/** List all past & active campaigns */
export const getCampaigns = () => api.get('/api/campaigns');

/** Start a new campaign
 * @param {{ target: string, name: string, stages: string[] }} data
 */
export const startCampaign = (data) => api.post('/api/campaigns', data);

/** Get campaign detail + stage statuses */
export const getCampaign = (id) => api.get(`/api/campaigns/${id}`);

/** Stop a running campaign */
export const stopCampaign = (id) => api.post(`/api/campaigns/${id}/stop`);

/** Get stage list with detected / missed status */
export const getCampaignStages = (id) => api.get(`/api/campaigns/${id}/stages`);
