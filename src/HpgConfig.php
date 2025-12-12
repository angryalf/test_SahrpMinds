<?php

declare(strict_types=1);

namespace Angryalf\Hpg;

use Angryalf\Hpg\Exceptions\MissedConfigException;

class HpgConfig
{
    private string $endpointUrl;
    private string $clientCertPath;
    private string $clientCertPassword;
    private string $clientKeyPath;
    private string $clientKeyPassword;
    private string $hmacSecret;


    public function __construct(
        string $endpointUrl,
        string $clientCertPath,
        string $clientCertPassword,
        string $clientKeyPath,
        string $clientKeyPassword,
        string $hmacSecret,
    ) {
        if (false === file_exists($clientCertPath)) {
            throw new MissedConfigException("Client certificate file not found at path: {$clientCertPath}");
        }

        if (false === file_exists($clientKeyPath)) {
            throw new MissedConfigException("Client key file not found at path: {$clientKeyPath}");
        }

        if (empty($hmacSecret)) {
            throw new MissedConfigException("HMAC secret cannot be empty");
        }

        $this->endpointUrl = $endpointUrl;
        $this->clientCertPath = $clientCertPath;
        $this->clientCertPassword = $clientCertPassword;
        $this->clientKeyPath = $clientKeyPath;
        $this->clientKeyPassword = $clientKeyPassword;
        $this->hmacSecret = $hmacSecret;
    }

    public function getEndpointUrl(): string
    {
        return $this->endpointUrl;
    }

    public function getClientCertPath(): string
    {
        return $this->clientCertPath;
    }

    public function getClientCertPassword(): string
    {
        return $this->clientCertPassword;
    }

    public function getClientKeyPath(): string
    {
        return $this->clientKeyPath;
    }

    public function getClientKeyPassword(): string
    {
        return $this->clientKeyPassword;
    }

    public function getHmacSecret(): string
    {
        return $this->hmacSecret;
    }
}
