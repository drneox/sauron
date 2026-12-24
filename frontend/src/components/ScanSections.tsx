import { ScanReport } from '../types/report'
import WhoisSection from './sections/WhoisSection'
import DnsSection from './sections/DnsSection'
import SslSection from './sections/SslSection'
import HeadersSection from './sections/HeadersSection'
import EmailSection from './sections/EmailSection'
import TechSection from './sections/TechSection'
import BreachSection from './sections/BreachSection'
import ExposedFilesSection from './sections/ExposedFilesSection'
import BlacklistSection from './sections/BlacklistSection'
import PortsSection from './sections/PortsSection'
import SubdomainsSection from './sections/SubdomainsSection'
import CorsSection from './sections/CorsSection'
import CookieSection from './sections/CookieSection'
import JsSecretsSection from './sections/JsSecretsSection'
import SecretVerificationSection from './sections/SecretVerificationSection'
import WafSection from './sections/WafSection'
import AliveSection from './sections/AliveSection'
import RobotsSection from './sections/RobotsSection'
import DnssecSection from './sections/DnssecSection'
import AdminSection from './sections/AdminSection'
import TlsAuditSection from './sections/TlsAuditSection'
import CloudStorageSection from './sections/CloudStorageSection'
import ApiExposureSection from './sections/ApiExposureSection'
import WaybackSection from './sections/WaybackSection'
import NucleiSection from './sections/NucleiSection'
import KevSection from './sections/KevSection'

/** Every module section of a scan, in the order of the scan report. The scan report and the
 * asset sheet (its latest scan) render the same blocks. */
export default function ScanSections({ modules }: { modules: ScanReport['modules'] }) {
  return (
    <div className="space-y-6">
      {/* Infrastructure & DNS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {modules.alive && <AliveSection data={modules.alive} />}
        <WhoisSection data={modules.whois} />
        <DnsSection data={modules.dns} />
        {modules.dnssec && <DnssecSection data={modules.dnssec} />}
        {modules.waf && <WafSection data={modules.waf} />}
      </div>

      {/* TLS / SSL */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SslSection data={modules.ssl} />
        {modules.tls && <TlsAuditSection data={modules.tls} />}
      </div>

      {/* HTTP Security */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <HeadersSection data={modules.headers} />
        {modules.cors && <CorsSection data={modules.cors} />}
        {modules.cookies && <CookieSection data={modules.cookies} />}
        <EmailSection data={modules.email} />
      </div>

      {/* Recon */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <TechSection data={modules.tech} frontendCve={modules.frontend_cve} />
        {modules.robots && <RobotsSection data={modules.robots} />}
        {modules.blacklist && <BlacklistSection data={modules.blacklist} />}
      </div>

      {/* Attack surface */}
      {modules.js_secrets && <JsSecretsSection data={modules.js_secrets} />}
      {modules.secret_verification && <SecretVerificationSection data={modules.secret_verification} />}
      {modules.admin && <AdminSection data={modules.admin} />}
      {modules.exposed && <ExposedFilesSection data={modules.exposed} />}
      {modules.breach && <BreachSection data={modules.breach} />}

      {/* Cloud & API */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {modules.cloud_storage && <CloudStorageSection data={modules.cloud_storage} />}
        {modules.api_exposure && <ApiExposureSection data={modules.api_exposure} />}
      </div>

      {/* Historical & Deep Scan */}
      {modules.wayback && <WaybackSection data={modules.wayback} />}
      {modules.nuclei && <NucleiSection data={modules.nuclei} />}
      {modules.kev && <KevSection data={modules.kev} />}

      {/* Network */}
      {modules.ports && <PortsSection data={modules.ports} />}
      {modules.subdomains && <SubdomainsSection data={modules.subdomains} />}
    </div>
  )
}
