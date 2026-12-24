<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Seed\SeedPasswords;

use function Swoole\Coroutine\run;

/**
 * Starts a test directory server from its option groups, refusing a bad option before anything stored is destroyed.
 */
final class ServerLauncher
{
    use ConsoleOptionsTrait;

    /**
     * Tests wait for this line before connecting.
     */
    public const READY_MARKER = 'server starting...';

    /**
     * @param list<ServerOptionGroupInterface> $groups
     * @param list<DirectoryLoaderInterface|PasswordSeedingLoaderInterface> $loaders
     */
    public function __construct(
        private readonly array $groups,
        private readonly array $loaders,
    ) {}

    /**
     * @return list<OptionGroupInterface>
     */
    public function optionGroups(): array
    {
        return [
            ...$this->groups,
            new FaultOptionGroup(),
            ...$this->loaders,
        ];
    }

    public function launch(
        InputInterface $input,
        OutputInterface $output,
        ServerOptions $options,
    ): int {
        try {
            $this->configure(
                $input,
                $options,
            );
        } catch (InvalidOptionException $e) {
            return $this->failOnInvalidOption(
                $e,
                $input,
                $output,
            );
        }
        $this->start(
            $input,
            $options,
        );

        return Command::SUCCESS;
    }

    private function start(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $this->prepareStorage($input);
        $container = $this->makeContainer(
            $input,
            $options,
        );
        $server = new LdapServer(
            $options,
            $container,
        );
        $this->load(
            $input,
            $server,
            $container,
            $options->getRunnerConfig()->getMode(),
        );
        $server->run();
    }

    private function prepareStorage(InputInterface $input): void
    {
        foreach ($this->groups as $group) {
            if ($group instanceof StoragePreparingGroupInterface) {
                $group->prepareStorage($input);
            }
        }
    }

    private function makeContainer(
        InputInterface $input,
        ServerOptions $options,
    ): Container {
        return Container::forServer(
            $options,
            (new FaultOptionGroup())->instances(
                $input,
                $options,
            ),
        );
    }

    /**
     * @throws InvalidOptionException when an option holds a value its group does not accept.
     */
    private function configure(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options->setOnServerReady(static fn() => fwrite(
            STDOUT,
            self::READY_MARKER . PHP_EOL,
        ));
        foreach ($this->groups as $group) {
            $group->apply(
                $input,
                $options,
            );
        }
        foreach ($this->loaders as $loader) {
            $loader->validate($input);
        }
    }

    /**
     * Loads inside a coroutine under Swoole, since its PDO storage only works inside one.
     */
    private function load(
        InputInterface $input,
        LdapServer $server,
        Container $container,
        RunnerMode $mode,
    ): void {
        $load = function () use ($input, $server, $container): void {
            $passwords = $this->seedPasswords(
                $input,
                $container,
            );
            foreach ($this->loaders as $loader) {
                $this->runLoader(
                    $loader,
                    $input,
                    $server,
                    $passwords,
                );
            }
        };
        if ($mode !== RunnerMode::Swoole) {
            $load();

            return;
        }

        run($load);
    }

    /**
     * Only a password source sees the server's password storage, and generated passwords stay salted without one.
     */
    private function seedPasswords(
        InputInterface $input,
        Container $container,
    ): SeedPasswords {
        foreach ($this->loaders as $loader) {
            if ($loader instanceof SeedPasswordSourceInterface) {
                return $loader->seedPasswords(
                    $input,
                    $container->get(PasswordStorageService::class),
                );
            }
        }

        return SeedPasswords::salted();
    }

    private function runLoader(
        DirectoryLoaderInterface|PasswordSeedingLoaderInterface $loader,
        InputInterface $input,
        LdapServer $server,
        SeedPasswords $passwords,
    ): void {
        if ($loader instanceof PasswordSeedingLoaderInterface) {
            $loader->load(
                $input,
                $server,
                $passwords,
            );

            return;
        }

        $loader->load(
            $input,
            $server,
        );
    }
}
