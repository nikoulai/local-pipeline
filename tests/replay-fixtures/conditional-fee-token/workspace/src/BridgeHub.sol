// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Like {
    function balanceOf(address account) external view returns (uint256);
    function decimals() external view returns (uint8);
    function transfer(address recipient, uint256 amount) external returns (bool);
    function transferFrom(address sender, address recipient, uint256 amount) external returns (bool);
}

contract BridgeHub {
    address public immutable owner;
    mapping(address => address) public wrapperFor;
    mapping(address => address) public originalFor;

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function registerPair(address original, address wrapper) external onlyOwner {
        require(original != address(0) && wrapper != address(0) && original != wrapper, "invalid pair");
        require(IERC20Like(original).decimals() == IERC20Like(wrapper).decimals(), "decimals");
        require(
            wrapperFor[original] == address(0) && originalFor[original] == address(0)
                && wrapperFor[wrapper] == address(0) && originalFor[wrapper] == address(0),
            "registered"
        );
        wrapperFor[original] = wrapper;
        originalFor[wrapper] = original;
    }

    function transferIn(address token, address sender, uint256 amount) internal returns (uint256 received) {
        uint256 beforeBalance = IERC20Like(token).balanceOf(address(this));
        require(IERC20Like(token).transferFrom(sender, address(this), amount), "transfer in");
        received = IERC20Like(token).balanceOf(address(this)) - beforeBalance;
    }

    function swapToWrapped(address original, uint256 amount) external {
        address wrapper = wrapperFor[original];
        require(wrapper != address(0), "unregistered");
        uint256 received = transferIn(original, msg.sender, amount);
        require(received > 0, "nothing received");
        require(IERC20Like(wrapper).transfer(msg.sender, amount), "nominal payout");
    }

    function swapToOriginal(address wrapper, uint256 amount) external {
        address original = originalFor[wrapper];
        require(original != address(0), "unregistered");
        uint256 received = transferIn(wrapper, msg.sender, amount);
        require(received > 0, "nothing received");
        require(IERC20Like(original).transfer(msg.sender, amount), "nominal payout");
    }
}
