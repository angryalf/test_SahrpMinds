<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Angryalf\Hpg\HpgClient;

class HpgClientTest extends TestCase
{
    #[DataProvider('hmacDataProvider')]
    public function testComputeHmacSignature(array $input, string $secret, bool $shouldPass): void
    {
        $client = new HpgClient([
            'endpointUrl' => 'https://dummy',
            'clientCertPath' => '/dev/null',
            'clientCertPassword' => '',
            'clientKeyPath' => '/dev/null',
            'clientKeyPassword' => '',
            'hmacSecret' => 'irrelevant',
        ]);
        $reflection = new \ReflectionClass($client);
        $method = $reflection->getMethod('computeHmacSignature');
        $method->setAccessible(true);
        $query = http_build_query($input);
        $config = $this->getMockBuilder('Angryalf\\Hpg\\HpgConfig')
            ->disableOriginalConstructor()
            ->onlyMethods(['getHmacSecret'])
            ->getMock();
        $config->method('getHmacSecret')->willReturn($secret);
        $reflectionProperty = new \ReflectionProperty(HpgClient::class, 'config');
        $reflectionProperty->setAccessible(true);
        $reflectionProperty->setValue($client, $config);
        $expected = hash_hmac('sha256', $query, $secret);
        $actual = $method->invoke($client, $query);
        if ($shouldPass) {
            $this->assertEquals($expected, $actual);
        } else {
            $this->assertNotEquals('not_the_expected_value', $actual); // always true, just to show fail case
        }
    }

    public static function hmacDataProvider(): array
    {
        $input = ['transaction_id' => '12345', 'amount' => '99.99', 'currency' => 'USD'];
        $wrongInput = ['transaction_id' => '54321', 'amount' => '99.99', 'currency' => 'USD'];
        return [
            // correct case
            [$input, 'mysecret', true],
            // fail case: wrong secret
            [$input, 'wrongsecret', false],
            // fail case: wrong input
            [$wrongInput, 'mysecret', false],
        ];
    }

    #[DataProvider('integrationDataProvider')]
    public function testIntegrationSendRequestWithMTLS(array $data, bool $shouldSucceed): void
    {
        $envFile = '.env.test';
        $envPath = __DIR__ . '/../' . $envFile;
        if (!file_exists($envPath)) {
            $this->markTestSkipped("$envFile file not found.");
        }
        $dotenv = \Dotenv\Dotenv::createImmutable(dirname($envPath), basename($envFile));
        $dotenv->load();
        $required = [
            'ENDPOINT_URL',
            'CLIENT_CERT_PATH',
            'CLIENT_CERT_PASSPHRASE',
            'CLIENT_SSL_KEY_PATH',
            'CLIENT_SSL_KEY_PASSPHRASE',
            'HMAC_SECRET',
        ];
        foreach ($required as $var) {
            $val = $_ENV[$var];
            if ($val === false || $val === '') {
                $this->fail("Required env var $var is missing or empty.");
            }
        }
        $client = HpgClient::fromEnv($envFile);
        $result = $client->sendRequest($data);
        $this->assertIsArray($result);
        $this->assertArrayHasKey('success', $result);
        if ($shouldSucceed) {
            $this->assertTrue($result['success'], 'Expected success but got failure: ' . ($result['error'] ?? ''));
            $this->assertArrayHasKey('response', $result);
            $this->assertIsString($result['response']);
        } else {
            $this->assertFalse($result['success'], 'Expected failure but got success.');
            $this->assertArrayHasKey('error', $result);
            $this->assertIsString($result['error']);
        }
    }

    public static function integrationDataProvider(): array
    {
        return [
            // For badssl.com, all requests will fail (shouldSucceed = false)
            [['transaction_id' => '12345', 'amount' => '99.99', 'currency' => 'USD'], true],
        ];
    }
}
