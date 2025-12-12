<?php

declare(strict_types=1);

namespace Angryalf\Hpg;

use Angryalf\Hpg\Exceptions\MissedConfigException;
use Angryalf\Hpg\HpgConfig;
use Dotenv\Dotenv;
use GuzzleHttp\Client;

class HpgClient
{
    private HpgConfig $config;
    private Client $httpClient;

    public function __construct(array $config = [])
    {
        try {
            $this->config = new HpgConfig(...$config);

        } catch (\Exception $exception) {
            throw new MissedConfigException($exception->getMessage());
        }

        $this->httpClient = new Client();
    }


    public static function fromEnv(string $envFile = '.env'): self
    {
        $envPath = __DIR__ . '/../' . $envFile;
        if (!file_exists($envPath)) {
            throw new MissedConfigException("$envFile file not found.");
        }

        $dotenv = Dotenv::createImmutable(dirname($envPath), basename($envFile));
        $dotenv->load();

        return new self([
            'endpointUrl' => $_ENV['ENDPOINT_URL'],
            'clientCertPath' => $_ENV['CLIENT_CERT_PATH'],
            'clientCertPassword' => $_ENV['CLIENT_CERT_PASSPHRASE'],
            'clientKeyPath' => $_ENV['CLIENT_SSL_KEY_PATH'],
            'clientKeyPassword' => $_ENV['CLIENT_SSL_KEY_PASSPHRASE'],
            'hmacSecret' => $_ENV['HMAC_SECRET'],
        ]);
    }

    public function sendRequest(array $data)
    {
        $query = http_build_query($data);
        $signature = $this->computeHmacSignature($query);



        $url = $this->config->getEndpointUrl() . '?' . $query;

        try {
            $headers = [
                'X-Signature' => $signature,
            ];
            // Debug: print headers to verify at runtime
            file_put_contents('/tmp/hpgclient_headers.log', var_export($headers, true));
            $response = $this->httpClient->request('GET', $url, [
                'headers' => $headers,
                'cert' => [$this->config->getClientCertPath(), $this->config->getClientCertPassword()],
                'ssl_key' => [$this->config->getClientKeyPath(), $this->config->getClientKeyPassword()],
                'verify' => true,
            ]);

            return [
                'success' => true,
                'response' => (string) $response->getBody(),
            ];
        } catch (\Exception $e) {
            return [
                'success' => false,
                'error' => $e->getMessage(),
            ];
        }
    }

    private function computeHmacSignature(string $query): string
    {
        return hash_hmac('sha256', $query, $this->config->getHmacSecret());
    }
}
