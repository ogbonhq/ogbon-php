<?php
// The few Laravel pieces the middleware touches, so it can be tested without the framework.

final class FakeAttributes
{
    /** @var array<string, mixed> */
    private array $items = [];

    public function set(string $key, mixed $value): void
    {
        $this->items[$key] = $value;
    }

    public function get(string $key): mixed
    {
        return $this->items[$key] ?? null;
    }
}

final class FakeLaravelRequest
{
    public FakeAttributes $attributes;

    /** @param array<string, string> $input @param array<string, string> $headers */
    public function __construct(private array $input, private array $headers, private string $ip, private string $path)
    {
        $this->attributes = new FakeAttributes();
    }

    public function header(string $name): ?string
    {
        return $this->headers[$name] ?? null;
    }

    public function input(string $key): mixed
    {
        return $this->input[$key] ?? null;
    }

    public function ip(): string
    {
        return $this->ip;
    }

    public function path(): string
    {
        return $this->path;
    }
}

if (!function_exists('response')) {
    function response(): object
    {
        return new class () {
            /** @return array{data: mixed, status: int} */
            public function json(mixed $data, int $status): array
            {
                return ['data' => $data, 'status' => $status];
            }
        };
    }
}
