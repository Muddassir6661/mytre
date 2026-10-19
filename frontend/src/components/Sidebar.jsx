import { NavLink } from 'react-router-dom';
import { useApp } from '../context/AppContext';
import './Sidebar.css';

const DashboardIcon = ({ active }) => (
  <svg width="15" height="15" viewBox="0 0 15 15" fill="none">
    <path d="M6 1H2C1.45 1 1 1.41 1 1.92V5.58C1 6.09 1.45 6.5 2 6.5H6C6.55 6.5 7 6.09 7 5.58V1.92C7 1.41 6.55 1 6 1Z" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5"/>
    <path d="M13.17 1H9.83C9.37 1 9 1.41 9 1.92V5.58C9 6.09 9.37 6.5 9.83 6.5H13.17C13.63 6.5 14 6.09 14 5.58V1.92C14 1.41 13.63 1 13.17 1Z" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5"/>
    <path d="M5.17 8.5H1.83C1.37 8.5 1 8.91 1 9.42V13.08C1 13.59 1.37 14 1.83 14H5.17C5.63 14 6 13.59 6 13.08V9.42C6 8.91 5.63 8.5 5.17 8.5Z" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5"/>
    <path d="M13 8.5H9C8.45 8.5 8 8.91 8 9.42V13.08C8 13.59 8.45 14 9 14H13C13.55 14 14 13.59 14 13.08V9.42C14 8.91 13.55 8.5 13 8.5Z" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5"/>
  </svg>
);

const CampaignIcon = ({ active }) => (
  <svg width="15" height="15" viewBox="0 0 15 15" fill="none">
    <path d="M7.5 5V8L9.5 10M14 7.5C14 11.09 11.09 14 7.5 14C3.91 14 1 11.09 1 7.5C1 3.91 3.91 1 7.5 1C11.09 1 14 3.91 14 7.5Z"
      stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5" strokeLinecap="round"/>
  </svg>
);

const ReportsIcon = ({ active }) => (
  <svg width="15" height="15" viewBox="0 0 15 15" fill="none">
    <path d="M2 1H9.7L13 4.25V14H2V1Z" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5" strokeLinejoin="round"/>
    <path d="M10 2V5H13" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
    <path d="M5 8H10M5 11H8.33" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5" strokeLinecap="round"/>
  </svg>
);

const DetectionsIcon = ({ active }) => (
  <svg width="15" height="15" viewBox="0 0 15 15" fill="none">
    <path d="M13.5 8.15C13.5 11.4 10.98 13.02 7.99 13.97C7.84 14.01 7.67 14.01 7.51 13.96C4.52 13.02 2 11.4 2 8.15V3.6C2 3.43 2.08 3.26 2.21 3.14C2.35 3.02 2.53 2.95 2.72 2.95C4.16 2.95 5.95 2.17 7.2 1.18C7.36 1.06 7.55 1 7.75 1C7.95 1 8.14 1.06 8.3 1.18C9.55 2.18 11.34 2.95 12.78 2.95C12.97 2.95 13.15 3.02 13.29 3.14C13.42 3.26 13.5 3.43 13.5 3.6V8.15Z"
      stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
    <path d="M6 7.25L7.25 8.5L9.75 6" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
  </svg>
);

const AttackIcon = ({ active }) => (
  <svg width="15" height="15" viewBox="0 0 15 15" fill="none">
    <path d="M3 5H2C1.45 5 1 5.45 1 6V12C1 12.55 1.45 13 2 13H3C3.55 13 4 12.55 4 12V6C4 5.45 3.55 5 3 5Z" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5"/>
    <path d="M8 2H7C6.45 2 6 2.49 6 3.1V11.9C6 12.51 6.45 13 7 13H8C8.55 13 9 12.51 9 11.9V3.1C9 2.49 8.55 2 8 2Z" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5"/>
    <path d="M13 8H12C11.45 8 11 8.37 11 8.83V12.17C11 12.63 11.45 13 12 13H13C13.55 13 14 12.63 14 12.17V8.83C14 8.37 13.55 8 13 8Z" stroke={active ? '#2fe0c4' : '#9aabb8'} strokeWidth="1.5"/>
  </svg>
);

const NAV_ITEMS = [
  { to: '/',                label: 'Dashboard',      Icon: DashboardIcon,  end: true },
  { to: '/new-campaign',    label: 'New Campaign',    Icon: CampaignIcon },
  { to: '/reports',         label: 'Reports',         Icon: ReportsIcon },
  { to: '/detections',      label: 'Detections',      Icon: DetectionsIcon, badge: true },
  { to: '/attack-coverage', label: 'ATT&CK Coverage', Icon: AttackIcon },
];

export default function Sidebar() {
  const { wazuhConnected, backendOnline, liveAlertCount } = useApp();

  return (
    <aside className="sidebar">
      <div className="sidebar-logo-area">
        <img src="/logo.svg" width="30" height="30" alt="MyTRE" />
        <div className="sidebar-logo-text">
          <span className="sidebar-brand text-sans-bold-16">MyTRE</span>
          <span className="sidebar-subtitle text-mono-10">Emulation Framework</span>
        </div>
      </div>

      <nav className="sidebar-nav">
        <div className="sidebar-nav-label text-sans-med-11">Navigation</div>
        {NAV_ITEMS.map(({ to, label, Icon, badge, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) =>
              `sidebar-nav-item text-sans-med-13${isActive ? ' active' : ''}`
            }
          >
            {({ isActive }) => (
              <>
                <Icon active={isActive} />
                <span>{label}</span>
                {badge && liveAlertCount > 0 && (
                  <span className="sidebar-badge text-mono-sb-9">{liveAlertCount}</span>
                )}
              </>
            )}
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className={`sidebar-status ${wazuhConnected ? 'sidebar-status--online' : backendOnline ? 'sidebar-status--warn' : 'sidebar-status--offline'}`}>
          <span className={`dot dot-6 ${
            wazuhConnected ? 'dot-green dot-glow-green pulse' :
            backendOnline  ? 'dot-orange' :
                             'dot-red'
          }`} />
          <span className="text-mono-10">
            {wazuhConnected
              ? 'Wazuh connected'
              : backendOnline
              ? 'Wazuh disconnected'
              : 'Backend offline'}
          </span>
        </div>
      </div>
    </aside>
  );
}
