/** @type {import('next').NextConfig} */
const backendOrigin = (process.env.BACKEND_INTERNAL_URL || 'http://localhost:8080').replace(/\/+$/, '');

const nextConfig = {
  reactStrictMode: true,
  cleanDistDir: false,
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: `${backendOrigin}/api/:path*`,
      },
      {
        source: '/v3/api-docs',
        destination: `${backendOrigin}/v3/api-docs`,
      },
      {
        source: '/v3/api-docs/:path*',
        destination: `${backendOrigin}/v3/api-docs/:path*`,
      },
    ];
  },
};

export default nextConfig;
