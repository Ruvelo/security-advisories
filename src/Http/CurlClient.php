<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Http;

use Closure;
use Http\Discovery\Psr17FactoryDiscovery;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Ruvelo\SecurityAdvisories\Exceptions\SourceUnavailable;
use Throwable;

/**
 * A small PSR-18 client on ext-curl, for platforms where discovery finds no
 * client (or finds one that conflicts with the host application's HTTP stack).
 * Pass it to JsonClient. It verifies TLS, applies the timeouts you give it
 * and stops reading an answer larger than $maxBytes. It follows a few
 * redirects, never from https to http, and a POST only to the same host;
 * Authorization and Cookie headers are dropped when the host changes. Anything but an answer
 * (DNS, connection, timeout, TLS) is thrown as CurlException; HTTP error
 * statuses are returned as responses, as PSR-18 wants.
 *
 * It still needs PSR-17 factories for the response: pass them, or let
 * php-http/discovery find any (nyholm/psr7, guzzle/psr7, laminas...).
 */
final class CurlClient implements ClientInterface
{
    private ?ResponseFactoryInterface $responses;
    private ?StreamFactoryInterface $streams;

    /** @var (Closure(string, string, array<string, string>, string): array{status: int, headers: array<string, list<string>>, body: string})|null */
    private readonly ?Closure $transport;

    /**
     * @param int $maxRedirects 0 never follows a redirect
     * @param int $maxBytes The largest answer read (after decompression)
     * @param (callable(string, string, array<string, string>, string): array{status: int, headers: array<string, list<string>>, body: string})|null $transport Replaces curl: gets method, url, headers and body. For tests, or to route through something else
     */
    public function __construct(
        ?ResponseFactoryInterface $responses = null,
        ?StreamFactoryInterface $streams = null,
        private readonly float $timeout = 10.0,
        private readonly float $connectTimeout = 5.0,
        private readonly int $maxRedirects = 3,
        ?callable $transport = null,
        private readonly int $maxBytes = JsonClient::MAX_BODY,
    ) {
        $this->responses = $responses;
        $this->streams = $streams;
        $this->transport = $transport === null ? null : $transport(...);
    }

    public static function isAvailable(): bool
    {
        return function_exists('curl_init');
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $uri = $request->getUri();
        $scheme = strtolower($uri->getScheme());

        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new CurlException('Only http and https URLs are supported, got "'.$scheme.'".', $request);
        }

        $headers = [];
        foreach ($request->getHeaders() as $name => $values) {
            // curl sets Host from the URL, which keeps it right across redirects.
            if (strtolower((string) $name) !== 'host') {
                $headers[(string) $name] = implode(', ', $values);
            }
        }

        $method = $request->getMethod();
        $url = (string) $uri;
        $body = (string) $request->getBody();

        for ($hop = 0; ; $hop++) {
            try {
                $answer = ($this->transport ?? $this->curl(...))($method, $url, $headers, $body);
            } catch (CurlException $e) {
                throw $e;
            } catch (Throwable $e) {
                throw new CurlException($e->getMessage(), $request, $e);
            }

            $location = self::header($answer['headers'], 'location');

            if ($this->maxRedirects <= 0 || $location === null || ! in_array($answer['status'], [301, 302, 303, 307, 308], true)) {
                break;
            }

            if ($hop >= $this->maxRedirects) {
                throw new CurlException('Too many redirects (more than '.$this->maxRedirects.').', $request);
            }

            [$url, $method, $body, $headers] = $this->redirect($request, $answer['status'], $url, $location, $method, $body, $headers);
        }

        try {
            $response = $this->responses()->createResponse($answer['status']);
            foreach ($answer['headers'] as $name => $values) {
                foreach ($values as $value) {
                    $response = $response->withAddedHeader($name, $value);
                }
            }

            return $response->withBody($this->streams()->createStream($answer['body']));
        } catch (SourceUnavailable $e) {
            throw new CurlException($e->getMessage(), $request, $e);
        }
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, headers: array<string, list<string>>, body: string}
     */
    private function curl(string $method, string $url, array $headers, string $body): array
    {
        if (! self::isAvailable()) {
            throw new \RuntimeException('ext-curl is not installed.');
        }

        $handle = curl_init();
        $sent = [];
        foreach ($headers as $name => $value) {
            $sent[] = $name.': '.$value;
        }

        $received = [];
        $content = '';
        $tooLarge = false;
        foreach ([
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $sent,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_HEADER => false,
            CURLOPT_ENCODING => '',
            CURLOPT_TIMEOUT_MS => max(1, (int) round($this->timeout * 1000)),
            CURLOPT_CONNECTTIMEOUT_MS => max(1, (int) round($this->connectTimeout * 1000)),
            // Redirects are followed by sendRequest(), which checks each one.
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_NOSIGNAL => true,
            // Counted after decompression, so a small gzip bomb can't fill memory.
            CURLOPT_WRITEFUNCTION => function ($curl, string $chunk) use (&$content, &$tooLarge): int {
                if (strlen($content) + strlen($chunk) > $this->maxBytes) {
                    $tooLarge = true;

                    return 0;
                }
                $content .= $chunk;

                return strlen($chunk);
            },
            // One block per response; the last one is the final answer after redirects.
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$received): int {
                $trimmed = trim($line);
                if (str_starts_with($trimmed, 'HTTP/')) {
                    $received = [];
                } elseif (str_contains($trimmed, ':')) {
                    [$name, $value] = explode(':', $trimmed, 2);
                    $received[trim($name)][] = trim($value);
                }

                return strlen($line);
            },
        ] as $option => $value) {
            curl_setopt($handle, $option, $value);
        }

        if ($method === 'HEAD') {
            curl_setopt($handle, CURLOPT_NOBODY, true);
        } elseif ($body !== '') {
            curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
        }

        $done = curl_exec($handle);

        if ($tooLarge) {
            curl_close($handle);

            throw new \RuntimeException('The answer is larger than '.$this->maxBytes.' bytes.');
        }

        if ($done === false) {
            $message = curl_error($handle);
            curl_close($handle);

            throw new \RuntimeException($message !== '' ? $message : 'no answer');
        }

        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);

        return ['status' => $status, 'headers' => $received, 'body' => $content];
    }

    /**
     * Checks a redirect and says where to go next, and how.
     *
     * @param array<string, string> $headers
     * @return array{0: string, 1: string, 2: string, 3: array<string, string>} URL, method, body and headers
     *
     * @throws CurlException When the redirect is refused
     */
    private function redirect(RequestInterface $request, int $status, string $url, string $location, string $method, string $body, array $headers): array
    {
        $next = self::resolve($url, $location);
        $from = parse_url($url);
        $to = $next === null ? false : parse_url($next);

        if ($next === null || ! is_array($from) || ! is_array($to) || ! isset($to['host']) || ! in_array(strtolower($to['scheme'] ?? ''), ['http', 'https'], true)) {
            throw new CurlException('Refused a redirect to "'.$location.'".', $request);
        }

        if (strtolower($from['scheme'] ?? '') === 'https' && strtolower($to['scheme']) !== 'https') {
            throw new CurlException('Refused a redirect from https to http.', $request);
        }

        $sameHost = strtolower($from['host'] ?? '') === strtolower($to['host']) && ($from['port'] ?? null) === ($to['port'] ?? null);

        if ($status === 303 || (in_array($status, [301, 302], true) && $method === 'POST')) {
            // Continues as a GET without the body, as browsers and curl do.
            $method = $method === 'HEAD' ? 'HEAD' : 'GET';
            $body = '';
            foreach (array_keys($headers) as $name) {
                if (in_array(strtolower($name), ['content-type', 'content-length'], true)) {
                    unset($headers[$name]);
                }
            }
        } elseif (! in_array($method, ['GET', 'HEAD'], true) && ! $sameHost) {
            throw new CurlException('Refused to send a '.$method.' on to another host.', $request);
        }

        if (! $sameHost) {
            foreach (array_keys($headers) as $name) {
                if (in_array(strtolower($name), ['authorization', 'cookie', 'proxy-authorization'], true)) {
                    unset($headers[$name]);
                }
            }
        }

        return [$next, $method, $body, $headers];
    }

    /**
     * @param array<string, list<string>> $headers
     */
    private static function header(array $headers, string $name): ?string
    {
        foreach ($headers as $key => $values) {
            if (strtolower($key) === $name && $values !== []) {
                return $values[count($values) - 1];
            }
        }

        return null;
    }

    /**
     * An absolute URL from a Location header, which may be relative.
     */
    private static function resolve(string $base, string $location): ?string
    {
        $location = trim($location);

        if ($location === '' || preg_match('/[\x00-\x20\x7F]/', $location) === 1) {
            return null;
        }

        if (preg_match('#^[a-z][a-z0-9+.-]*:#i', $location) === 1) {
            return $location;
        }

        $parts = parse_url($base);
        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        if (str_starts_with($location, '//')) {
            return $parts['scheme'].':'.$location;
        }

        $origin = $parts['scheme'].'://'.$parts['host'].(isset($parts['port']) ? ':'.$parts['port'] : '');

        if (str_starts_with($location, '/')) {
            return $origin.$location;
        }

        $path = $parts['path'] ?? '/';

        return $origin.substr($path, 0, (int) strrpos($path, '/') + 1).($path === '' ? '/' : '').$location;
    }

    private function responses(): ResponseFactoryInterface
    {
        try {
            return $this->responses ??= Psr17FactoryDiscovery::findResponseFactory();
        } catch (Throwable $e) {
            throw SourceUnavailable::because('HTTP', 'No PSR-17 response factory found. Pass one in, or install nyholm/psr7.', $e);
        }
    }

    private function streams(): StreamFactoryInterface
    {
        try {
            return $this->streams ??= Psr17FactoryDiscovery::findStreamFactory();
        } catch (Throwable $e) {
            throw SourceUnavailable::because('HTTP', 'No PSR-17 stream factory found. Pass one in, or install nyholm/psr7.', $e);
        }
    }
}
